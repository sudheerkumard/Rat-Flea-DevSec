{{/* Copyright (c) 2026 Sudheer Kumar. SPDX-License-Identifier: AGPL-3.0-only. */}}
{{- define "ratflea.name" -}}{{ .Release.Name }}-ratflea{{- end -}}
{{- define "ratflea.labels" -}}
app.kubernetes.io/name: ratflea
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "ratflea.selector" -}}
app.kubernetes.io/name: ratflea
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: api
{{- end -}}
{{- define "ratflea.image" -}}
{{ .Values.image.repository }}{{ if .Values.image.digest }}@{{ .Values.image.digest }}{{ else }}:{{ .Values.image.tag }}{{ end }}
{{- end -}}
{{- define "ratflea.serviceAccount" -}}
{{ default (include "ratflea.name" .) .Values.serviceAccount.name }}
{{- end -}}
{{- define "ratflea.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile: { type: RuntimeDefault }
{{- end -}}
{{- define "ratflea.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities: { drop: [ALL] }
{{- end -}}
{{- define "ratflea.secretEnv" -}}
{{- range $k, $v := .Values.secrets.keys }}
- name: {{ $v }}
  valueFrom: { secretKeyRef: { name: {{ $.Values.secrets.name }}, key: {{ $v }} } }
{{- end }}
{{- end -}}
