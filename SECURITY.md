# Security Policy

## Reporting a vulnerability

请不要在公开 issue 中提交漏洞细节或真实凭证。请通过 GitHub 仓库的
**Security → Report a vulnerability**（私密安全公告）向维护者报告，并附上
复现步骤和影响范围。

## Never commit secrets

本仓库不包含也不接受真实的部署凭证。提交前请确认以下内容没有进入仓库或
发布工件：

- `NP_ADMIN_TOKEN`（`adm_...`）——拥有管理页面的最高权限；
- `npk_...` 客户端 key——可顶替客户端上线并访问其绑定的内网服务；
- `server.env`、`client.env`、`data/keys.json`、`data/admin-token`；
- TLS 私钥、证书和 `.lego/` 账户数据；
- 真实域名、公网 IP、内网地址、客户名称等部署环境信息。

如果凭证不小心被提交或分享：立即在管理页面轮换 / 停用对应 key，并更换
admin token。仅从仓库中删除文件不足以消除泄露，还要检查 git 历史和所有
发布出去的压缩包、构建产物。

## Deployment notes

- 管理页面默认只监听 `127.0.0.1:9000`，建议通过 SSH 隧道或 HTTPS 反代访问；
- 管理页面若暴露到公网，务必使用强随机 admin token 并强制 HTTPS；
- 控制口数据默认不加密，跨公网请启用 TLS（`--tls-cert` / `--tls-key`）
  或通过 HTTPS 反代提供 WebSocket 隧道；
- 只代理自己拥有或获授权访问的设备与网络。
