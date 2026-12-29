"""Read publication evidence from GitHub and the registry. This module never writes."""

import base64
import hashlib
import io
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from .promotion_policy import CATALOG, CONFIG_REPOSITORY, WORKLOAD_API, PolicyError, is_sha, require

SAFE_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")


class ApiFailure(PolicyError):
    pass


class RejectedImage(PolicyError):
    pass


def verify_run(request, run, service=WORKLOAD_API):
    """Check that the workflow attempt is the successful publication of this commit on main."""
    require(isinstance(run, dict), "Missing trusted workflow attempt")
    expected = {
        "id": request.run_id, "run_attempt": request.run_attempt, "path": service.workflow,
        "head_sha": request.sha, "head_branch": "main", "event": "push", "conclusion": "success",
    }
    repository = run.get("head_repository")
    require(isinstance(repository, dict)
            and str(repository.get("full_name", "")).lower() == service.source_repository
            and all(type(run.get(key)) is type(value) and run[key] == value for key, value in expected.items()),
            "Workflow attempt is not the successful source publication")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubReader:
    """GET only. Redirects cannot carry the GitHub token to artifact storage."""

    def __init__(self, token, opener=None):
        if not token:
            raise ApiFailure("Missing GitHub read authentication")
        self.token = token
        self.opener = opener or urllib.request.build_opener(NoRedirect()).open

    def _request(self, url, authenticated):
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if authenticated:
            headers["Authorization"] = f"Bearer {self.token}"
        return self.opener(urllib.request.Request(url, headers=headers, method="GET"), timeout=12)

    def _read(self, url, *, missing=False, artifact=False, with_links=False):
        try:
            try:
                response = self._request(url, True)
            except urllib.error.HTTPError as error:
                error.close()
                if missing and error.code == 404:
                    return None
                if not artifact or error.code not in (301, 302, 303, 307, 308):
                    raise
                target = urllib.parse.urlsplit(error.headers.get("Location", ""))
                host = target.hostname or ""
                require(target.scheme == "https" and not target.username and not target.password
                        and target.port in (None, 443)
                        and (host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com")),
                        "Unexpected GitHub artifact redirect")
                response = self._request(target.geturl(), False)
            with response:
                data = response.read(4 * 1024 * 1024 + 1)
                links = response.headers.get_all("Link", []) if with_links else []
            require(len(data) <= 4 * 1024 * 1024, "GitHub response exceeds preview limit")
            return (data, links) if with_links else data
        except TimeoutError:
            raise ApiFailure("GitHub read timed out") from None
        except urllib.error.HTTPError as error:
            if error.code in (403, 429) and (
                error.code == 429 or error.headers.get("X-RateLimit-Remaining") == "0"
                or error.headers.get("Retry-After")
            ):
                raise ApiFailure("GitHub rate limit reached; retry after the service limit resets") from None
            raise ApiFailure(f"GitHub read failed (HTTP {error.code})") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, TimeoutError):
                raise ApiFailure("GitHub read timed out") from None
            raise ApiFailure("GitHub read unavailable") from None
        except OSError:
            raise ApiFailure("GitHub read unavailable") from None

    @staticmethod
    def _url(repository, endpoint):
        require(repository in {CONFIG_REPOSITORY, *(service.source_repository for service in CATALOG.values())},
                "Unexpected GitHub repository")
        return f"https://api.github.com/repos/{repository}/{endpoint}"

    def get(self, repository, endpoint, *, missing=False, with_links=False):
        url = self._url(repository, endpoint)
        if with_links:
            data, links = self._read(url, with_links=True)
            return json.loads(data), links
        data = self._read(url, missing=missing)
        return None if data is None else json.loads(data)

    def head(self, repository):
        sha = self.get(repository, "git/ref/heads/main")["object"]["sha"]
        require(is_sha(sha), "Unexpected GitHub main SHA")
        return sha

    def file(self, repository, path, ref, *, missing=False):
        require(is_sha(ref) and SAFE_PATH.fullmatch(path) and ".." not in path, "Unexpected config file or ref")
        item = self.get(repository, f"contents/{path}?ref={ref}", missing=missing)
        if item is None:
            return None
        require(item["type"] == "file" and item["encoding"] == "base64", "Unsupported GitHub file response")
        return base64.b64decode("".join(item["content"].split()), validate=True).decode("utf-8")

    def receipt(self, request, service=WORKLOAD_API, *, missing=False):
        name = f"publication-receipt-{request.run_attempt}"
        listing = self.get(service.source_repository, f"actions/runs/{request.run_id}/artifacts?name={name}")
        artifacts = [
            item for item in listing["artifacts"]
            if item["name"] == name and item["expired"] is False
        ]
        if missing and not artifacts:
            return None
        require(len(artifacts) == 1 and listing["total_count"] == 1, "Missing or ambiguous publication artifact")
        artifact = artifacts[0]
        require(type(artifact["id"]) is int and artifact["id"] > 0, "Invalid artifact ID")
        endpoint = f"actions/artifacts/{artifact['id']}/zip"
        data = self._read(self._url(service.source_repository, endpoint), artifact=True)
        require(artifact.get("digest") == "sha256:" + hashlib.sha256(data).hexdigest(),
                "Publication artifact ZIP digest mismatch")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            require(len(entries) == 1 and entries[0].filename == "publication-receipt.json"
                    and entries[0].file_size <= 16384, "Unexpected receipt archive layout")
            return json.loads(archive.read(entries[0]))


def registry_digest(request, *, media_type, image_id, service=WORKLOAD_API):
    # Registry inspection may use Docker's credential store. Do not pass
    # GitHub API credentials to the Docker CLI or its Buildx plugin.
    env = os.environ.copy()
    for key in ("CONFIG_READ_TOKEN", "WORKLOAD_READ_TOKEN", "PROMOTION_SOURCE_READ_TOKEN",
                "PROMOTION_CONFIG_READ_TOKEN", "PROMOTION_APP_TOKEN"):
        env.pop(key, None)

    for ref in (f"{service.image_repository}:{request.sha}", f"{service.image_repository}@{request.digest}"):
        try:
            result = subprocess.run(
                ["docker", "buildx", "imagetools", "inspect", ref, "--raw"],
                capture_output=True, check=True, timeout=20, env=env,
            )
            manifest = json.loads(result.stdout)
            digest = "sha256:" + hashlib.sha256(result.stdout).hexdigest()
            require(digest == request.digest and manifest["mediaType"] == media_type
                    and manifest["config"]["digest"] == image_id,
                    "Registry manifest bytes, media type or scanned image ID do not match")
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
            if isinstance(error, PolicyError):
                raise
            raise PolicyError("Registry manifest could not be verified") from None
    return request.digest


def check_rejection_history(reader, request, service=WORKLOAD_API):
    """Stop a routine release after a reviewer closed a pull request for the same SHA."""
    if request.mode == "repromote":
        return
    for page in range(1, 11):
        pulls = reader.get(CONFIG_REPOSITORY, f"pulls?state=closed&base=main&per_page=100&page={page}")
        for pull in pulls:
            head = pull["head"]
            ref = head["ref"]
            repository = head.get("repo") or {}
            if (str(repository.get("full_name", "")).lower() == CONFIG_REPOSITORY
                    and re.fullmatch(rf"promotion/{re.escape(service.name)}/g[1-9][0-9]*-[0-9a-f]{{40}}", ref)
                    and ref.endswith(f"-{request.sha}")):
                status = reader.get(CONFIG_REPOSITORY, f"pulls/{int(pull['number'])}")
                if not status["merged_at"]:
                    raise RejectedImage("Prior closed promotion requires a recorded block and fresh re-promotion")
        if len(pulls) < 100:
            return
    raise PolicyError("Promotion rejection history exceeds the verified scan limit")
