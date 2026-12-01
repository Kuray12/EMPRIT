# Deliberately weak web target used ONLY by the automated test profile (never deployed).
FROM nginx:1.27.3-alpine
RUN apk add --no-cache openssl \
 && mkdir -p /etc/nginx/certs \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=wrong-name.invalid" \
      -keyout /etc/nginx/certs/key.pem -out /etc/nginx/certs/cert.pem >/dev/null 2>&1 \
 && rm /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/conf.d/target.conf
