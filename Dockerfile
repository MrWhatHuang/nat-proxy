# syntax=docker/dockerfile:1
# Copyright (c) natproxy contributors
#
# 构建 natproxy server 镜像：docker build -t natproxy .
# 默认命令：natproxy server --listen :7000 --admin-listen :9000 --data-dir /data
#
# 多架构（amd64 + arm64）由 buildx 用 BUILDPLATFORM 上的 Go 交叉编译，不需要 QEMU。
# 运行镜像是 distroless（没有 shell）：数据文件用 docker cp 取出。


FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/natproxy ./cmd/natproxy \
 && mkdir -p /out/data && chown 65532:65532 /out/data

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/natproxy /usr/local/bin/natproxy
COPY --from=build --chown=65532:65532 /out/data /data
WORKDIR /data

EXPOSE 7000 9000
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/natproxy"]
CMD ["server", "--listen", ":7000", "--admin-listen", ":9000", "--data-dir", "/data"]
