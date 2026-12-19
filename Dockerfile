# syntax=docker/dockerfile:1
# 基础镜像以 digest 固定，保留可读 tag；digest 保证内容不可变。由 Dependabot 创建 PR 更新，所需检查通过后合并。
FROM openpolicyagent/opa:1.23.3@sha256:012b67c82077e3cefb3e461a619d76f02edc1ecac8bb6c5eb1488946ecf92b74

COPY policies /policies

CMD ["run", "--server", "--addr=0.0.0.0:8181", "/policies"]