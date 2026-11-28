FROM nginx:alpine
RUN rm -rf /usr/share/nginx/html/*
COPY index.html styles.css scripts.js logo.png third-floor-times.png favicon.png /usr/share/nginx/html/
EXPOSE 80
