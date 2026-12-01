FROM node:22.23.5-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.30.8-alpine
RUN apk add --no-cache openssl && rm /etc/nginx/conf.d/default.conf
COPY nginx/emprit.conf.template /etc/nginx/templates/default.conf.template
COPY nginx/15-emprit-tls.sh /docker-entrypoint.d/15-emprit-tls.sh
RUN chmod 0755 /docker-entrypoint.d/15-emprit-tls.sh
COPY --from=build /src/dist /usr/share/nginx/html
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1/ || exit 1
