{{- define "service.databaseEnv" -}}
env:
  - name: PGHOST
    value: {{ .Chart.Name }}-postgres
  - name: PGDATABASE
    value: app
  - name: PGUSER
    value: app
  - name: PGPASSWORD
    valueFrom:
      secretKeyRef:
        name: {{ .Chart.Name }}-postgres
        key: password
{{- end }}
