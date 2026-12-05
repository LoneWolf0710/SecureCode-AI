# python-runner — sandbox base image for Python security test harnesses (Phase 3)
# Built with: docker build -t securecode/python-runner infra/sandbox-images/python-runner
#             docker compose --profile sandbox build
#
# The runner overrides the command and mounts the submission workspace
# read-only at /sandbox/work, so this image only has to provide a test runner.
FROM python:3.11-slim

# pytest-timeout gives the harness a secondary in-process deadline; the hard
# wall-clock limit is enforced by the Docker wait call.
RUN pip install --no-cache-dir pytest==8.* pytest-timeout==2.*

# Run as an unprivileged user: the container has dropped capabilities and no
# network, but defense in depth is cheap.
RUN useradd --create-home --uid 10001 sandbox && mkdir -p /sandbox/work
WORKDIR /sandbox

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/sandbox/work \
    HOME=/tmp

USER sandbox

CMD ["pytest", "-q", "--no-header", "-p", "no:cacheprovider", "/sandbox/work"]
