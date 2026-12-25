FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:alpine
# The template is rendered by the nginx image entrypoint (envsubst) at start-up.
COPY deploy/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY deploy/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --chmod=755 deploy/25-nextrace-ipv6.sh /docker-entrypoint.d/25-nextrace-ipv6.sh
COPY --chmod=755 deploy/30-nextrace-tls.sh /docker-entrypoint.d/30-nextrace-tls.sh
COPY --from=build /src/dist /usr/share/nginx/html
ENV NEXTRACE_HTTP_PORT=8080 NEXTRACE_HTTPS_PORT=8443 NEXTRACE_API_UPSTREAM=127.0.0.1:8000
EXPOSE 8080 8443
