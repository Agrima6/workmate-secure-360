# Builds the agents and runs the server. Attach a persistent volume at /data (SQLite lives there).
# (No VOLUME line: Railway rejects it.)
FROM golang:1.23 AS agents
WORKDIR /src
COPY agent ./agent
RUN cd agent && sh build.sh

FROM python:3.12-slim
WORKDIR /app
COPY server ./server
COPY dashboard ./dashboard
COPY agent/checks_windows.ps1 agent/checks_mac.sh ./agent/
COPY data/vuln_db.json data/latest_sources.json data/default_policies.json data/latest_versions.json ./data/
COPY --from=agents /src/agent/dist ./agent/dist
ENV PORT=8080 VULNWATCH_DB=/data/vulnwatch.db
EXPOSE 8080
CMD ["python", "server/app.py"]
