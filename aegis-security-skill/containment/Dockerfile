# Second layer: run the guarded agent inside a container.
#
# The admission filter (scripts/aegis_core.py) runs *inside* this image, so a
# command has to pass the policy and then live with the container's limits.
# Build from the repo root:
#     docker build -f containment/Dockerfile -t aegis-agent .
#
# NOT VERIFIED: no Docker daemon was available when this was written. See
# containment/README.md.

FROM python:3.12-slim

# Unprivileged user; the filter should never need root for anything.
RUN useradd --create-home --uid 10001 agent

WORKDIR /work

COPY scripts/ /opt/aegis/scripts/
COPY references/ /opt/aegis/references/
COPY SKILL.md /opt/aegis/SKILL.md

ENV PYTHONPATH=/opt/aegis/scripts \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER agent

# Workdir is the workspace root the filter enforces; --cmd is appended by the
# caller, so `docker run ... aegis-agent "git status"` works.
ENTRYPOINT ["python", "/opt/aegis/scripts/guard_tool.py", "--root", "/work"]
