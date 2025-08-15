# Okta PKCE 授权码完整 Java 示例

本项目演示如何使用 Okta 的 Authorization Code with PKCE 流程完成登录并获取令牌（access token、id token、refresh token）以及调用 `/userinfo`。纯 Java 11，无需 Spring。

## 先决条件
- 已创建 Okta OIDC 应用（建议类型：Native Application）
- 记下以下信息：
  - OKTA_ISSUER，例如：`https://dev-123456.okta.com/oauth2/default`
  - OKTA_CLIENT_ID
  - 在应用中将 `http://127.0.0.1:8765/callback` 加到登录重定向 URI（也可通过环境变量 `APP_PORT` 自定义端口）

## 构建
```bash
cd /workspace/okta-pkce-java
mvn -q -DskipTests package
```
构建完成后会生成可执行 fat-jar：`target/okta-pkce-java-1.0.0-shaded.jar`

## 运行
设置环境变量并运行：
```bash
export OKTA_ISSUER="https://your-domain.okta.com/oauth2/default"
export OKTA_CLIENT_ID="your_client_id"
# 可选，默认："openid profile email offline_access"
export OKTA_SCOPES="openid profile email offline_access"

# 可选：自定义回调端口
export APP_PORT=8765

java -jar target/okta-pkce-java-1.0.0-shaded.jar
```
程序会：
- 启动本地回调服务 `http://127.0.0.1:{PORT}/callback`
- 生成 PKCE 参数并打开/打印授权链接
- 完成授权后自动交换 token，并打印 access_token / id_token / refresh_token
- 演示调用 `/userinfo`
- 如有 refresh_token，会演示使用刷新令牌获取新的 access_token

## 常见问题
- 如果浏览器未自动打开，请手动复制控制台中的授权链接到浏览器访问。
- 如果 180 秒未完成回调，将超时退出。
- 如果你使用 `OKTA_DOMAIN`（如 `dev-xxx.okta.com`）也可以，不设置 `OKTA_ISSUER` 时程序会自动拼出 `https://{domain}/oauth2/default`。