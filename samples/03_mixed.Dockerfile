# build stage
FROM node AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM golang:1.22 AS tools
RUN go install example.com/tool@v1.0.0

FROM nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS web
COPY --from=build /src/dist /usr/share/nginx/html
RUN apt-get update && \
    # comment inside continuation
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*
USER root
HEALTHCHECK NONE
EXPOSE 20-30

FROM web AS final
ENV DB_PASSWORD_FILE=/run/secrets/db_password
ENV API_KEY=$BUILD_API_KEY
