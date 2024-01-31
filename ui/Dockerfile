FROM docker.io/library/golang:1.25 AS builder
WORKDIR /
COPY go.mod go.sum /
RUN go mod download && go mod verify
COPY . .
ENV CGO_ENABLED 0
RUN go build -v -o /beagle-ui .
# ---
FROM lscr.io/linuxserver/code-server:latest
RUN chown -R abc: /config
USER abc
# Install the sarif viewer extension
RUN /app/code-server/lib/node /app/code-server \
    --user-data-dir /config/data \
    --extensions-dir /config/extensions \
    --install-extension ms-sarifvscode.sarif-viewer
COPY --from=builder /beagle-ui /
EXPOSE 8080
VOLUME /output
VOLUME /codeql
ENTRYPOINT ["/beagle-ui", "ui", "--run-vscode=local", "--codeql-basedir=/codeql", "--data-basedir=/output"]
