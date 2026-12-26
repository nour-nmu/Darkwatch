# Lab target: a shop page on nginx 1.18.0 with old JavaScript libraries.
# The versions are the ground truth. Do not change them without changing docs/web-app.md.
FROM node:22-bookworm-slim AS libraries
WORKDIR /lib
RUN npm install --no-audit --no-fund jquery@3.4.1 bootstrap@3.3.7 jquery-ui-dist@1.12.1

FROM nginx:1.18.0
COPY index.html /usr/share/nginx/html/
COPY --from=libraries /lib/node_modules/jquery/dist/jquery.min.js /usr/share/nginx/html/js/
COPY --from=libraries /lib/node_modules/bootstrap/dist/js/bootstrap.min.js /usr/share/nginx/html/js/
COPY --from=libraries /lib/node_modules/bootstrap/dist/css/bootstrap.min.css /usr/share/nginx/html/css/
COPY --from=libraries /lib/node_modules/jquery-ui-dist/jquery-ui.min.js /usr/share/nginx/html/js/
