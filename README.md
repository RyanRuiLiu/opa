# opa

`ryanliu.cn` 的 Open Policy Agent（OPA）策略与部署仓库，作为各业务项目唯一的 Policy Decision Point（PDP）。官方项目与上游仓库简称为 `opa`（`open-policy-agent/opa`），本仓库沿用平台以组件官方名命名的惯例。

> 生产部署状态以 infra 发布记录为准；本仓库文件定义目标策略与部署配置。

## 仓库结构

| 路径 | 用途 |
| --- | --- |
| `policies/ntu_shower/authz/policy.rego` | `ntu-shower` 授权策略，包名 `ntu_shower.authz`，唯一决策规则 `allow`，默认拒绝 |
| `policies/ntu_shower/authz/policy_test.rego` | 策略单元测试，包名 `ntu_shower.authz_test` |
| `Dockerfile` | 基于官方镜像 `openpolicyagent/opa`（tag 与 digest 固定），将策略复制到 `/policies`，并加入探测本机 `/health` 的静态健康检查程序 |
| `healthcheck/` | 无外部依赖的 Go 健康检查程序及测试，供镜像 `HEALTHCHECK` 使用 |
| `compose.yaml` | 平台标准编排：非 root、只读根文件系统、`cap_drop: ALL`、仅接入 `web` 网络、不发布端口 |
| `.github/workflows/docker.yml` | `policy` 策略门禁；复用共享构建工作流；`main` 上构建成功后调 `deploy-opa` 钩子 |

## 策略约定

- 策略按项目分目录组织，目录与 Rego 包名一致；规则与变量使用 `snake_case`。
- 每个项目以 `default allow := false` 默认拒绝，对外只暴露 `allow` 布尔决策。
- 业务服务查询官方 Data API：`POST /v1/data/ntu_shower/authz/allow`，请求体为 `{"input": ...}`。
- 输入属性使用 `subject`、`resource`、`action`；`subject.device_scope` 使用 `{ "all_devices": bool, "device_ids": [...] }`，`resource.scope` 必须为 `global`、`fleet` 或 `device`（`device` 范围必须提供 `device_id`）；缺失或非法范围默认拒绝。
- 策略变更必须同时更新测试，并通过以下门禁：

```bash
opa fmt --fail --diff policies
opa check --strict policies
opa test policies -v
```

## 部署

分支保护必须将 `policy` 与 `docker / build` 设为 required checks。完成 infra 项目登记与 `deploy-opa` 钩子配置后，推送 `main` 自动执行：策略门禁 → 构建并推送 ACR 镜像（单一 `main` 标签）→ 以提交 SHA 与镜像 digest 签名的 webhook 触发服务器 `deploy opa release` → 服务器检出该 SHA 的配置、按 `main@digest` 拉取镜像并启动容器。回滚在服务器执行 `deploy opa rollback`。

| 项 | 值 |
| --- | --- |
| 应用目录 | `/opt/opa` |
| 内部地址 | `http://opa:8181`（仅 `web` 网络） |
| 健康检查 | Docker `HEALTHCHECK` 执行 `/healthcheck`，请求 `GET http://127.0.0.1:8181/health` |
| 备份登记 | 无（无状态，策略随镜像发布） |
| 部署钩子 | `deploy-opa` |

OPA 不发布公网端口，不新增 Caddy 站点。业务服务通过 `OPA_URL` 访问其 Data API；OPA 不可用时业务服务默认拒绝并返回 `503 auth-unavailable`。