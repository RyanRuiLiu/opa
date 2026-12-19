# syntax=docker/dockerfile:1
# 基础镜像以 digest 固定，保留可读 tag；digest 保证内容不可变。由 Dependabot 创建 PR 更新，所需检查通过后合并。
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS healthcheck

WORKDIR /src

COPY healthcheck/go.mod healthcheck/main.go ./

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /healthcheck .

FROM openpolicyagent/opa:1.23.3@sha256:012b67c82077e3cefb3e461a619d76f02edc1ecac8bb6c5eb1488946ecf92b74

COPY policies /policies
COPY --from=healthcheck /healthcheck /healthcheck

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/healthcheck"]

CMD ["run", "--server", "--addr=0.0.0.0:8181", "/policies"]
