# The self-hosted inbox: tools/serve-postgres.mjs with PostgreSQL storage (docs/postgres.md).
# Run it with compose.yml. Settings and secrets come from the environment at run time, never from the image.
# node:22.23.5-alpine, pinned by digest
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
# Exact versions from the lockfile; pg is an optional dependency, so --omit=dev keeps it.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY db ./db
COPY src ./src
COPY tools/postgres.mjs tools/serve-postgres.mjs ./tools/
USER node
ENV MAIL_HTTP_HOST=0.0.0.0 MAIL_HTTP_PORT=4195
EXPOSE 4195
CMD ["node", "tools/serve-postgres.mjs"]
