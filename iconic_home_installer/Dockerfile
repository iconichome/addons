ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:latest
FROM ${BUILD_FROM}

RUN apk add --no-cache curl jq python3 py3-aiohttp py3-cryptography

COPY care_agent.py /care_agent.py
COPY run.sh /run.sh
RUN chmod a+x /run.sh /care_agent.py

CMD [ "/run.sh" ]
