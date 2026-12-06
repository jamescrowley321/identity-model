FROM nginx:1.27.3@sha256:bc2f6a7c8ddbccf55bdb19659ce3b0a92ca6559e86d42677a5a02ef6bda2fcef

# The entrypoint renders templates/nginx.conf.template to /etc/nginx/nginx.conf,
# substituting only IM_* variables (the listen ports).
ENV NGINX_ENVSUBST_OUTPUT_DIR=/etc/nginx \
    NGINX_ENVSUBST_FILTER=^IM_ \
    IM_CONF_SUITE_PORT=8443 \
    IM_CONF_MTLS_PORT=8444
COPY nginx.conf.template /etc/nginx/templates/nginx.conf.template
