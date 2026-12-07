ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:latest
FROM ${BUILD_FROM}

RUN apk add --no-cache curl jq python3 py3-aiohttp py3-cryptography

COPY config.yaml /config.yaml
COPY care_version.py /care_version.py
COPY care_agent.py /care_agent.py
COPY care_runtime.py /care_runtime.py
COPY care_commissioning.py /care_commissioning.py
COPY care_mesh.py /care_mesh.py
COPY delegation_policy.py /delegation_policy.py
COPY care_update.py /care_update.py
COPY care_bootstrap.py /care_bootstrap.py
COPY care_maintenance.py /care_maintenance.py
COPY care_recovery.py /care_recovery.py
COPY maintenance_snapshot.py /maintenance_snapshot.py
COPY care_registry.py /care_registry.py
COPY registry_policy.py /registry_policy.py
COPY software_maintenance.py /software_maintenance.py
COPY integration.tar.gz /integration.tar.gz
COPY release-manifest.json /release-manifest.json
COPY release-public-key.txt /release-public-key.txt
COPY run.sh /run.sh
RUN chmod a+x /run.sh /care_agent.py

CMD [ "/run.sh" ]
