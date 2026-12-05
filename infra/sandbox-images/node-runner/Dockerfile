# node-runner — sandbox base image for JS/TS security test harnesses (Phase 3)
# Built with: docker build -t securecode/node-runner infra/sandbox-images/node-runner
#             docker compose --profile sandbox build
#
# The runner overrides the command and mounts the submission workspace
# read-only at /sandbox/work.
FROM node:20-slim

WORKDIR /sandbox
RUN npm install --no-save jest@29 ts-jest@29 typescript@5 @types/jest@29

# Jest writes its cache under HOME; /tmp is a writable tmpfs inside the
# container while /sandbox/work stays read-only.
ENV HOME=/tmp \
    CI=1 \
    NODE_ENV=test

USER node

CMD ["npx", "jest", "--forceExit", "--silent", "--ci"]
