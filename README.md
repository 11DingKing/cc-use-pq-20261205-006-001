# 联院密文交接站

实验室把已经形成的结果交给有权复核的协作单位。交接站保存密文和交接证据，记录何时接受提交、授权下载以及最终由谁确认。报告正文由发送方在本地封装、由收件方在本地开封。项目用不透明二进制文件表示报告。

## 运行

运行环境使用 Node.js 22.23.4 和 npm 10.9.9，无第三方包。测试与验收使用 OpenSSL 生成短期合成证书。服务与请求工具在回环地址运行，双方都校验证书，传输使用 TLS 1.3。服务端证书需包含 IP 地址 `127.0.0.1` 的主体备用名。CA、证书和私钥从参数指定的本地文件读取。将服务器数据库、收件日记和私钥保存在各自受限的目录中。

```sh
npm start -- serve --database relay.sqlite --port 8443 --cert server.pem --key server.key --ca ca.pem
npm test
npm run build
npm run acceptance
npm run acceptance:handover
```

`npm run acceptance` 运行初始验收：不可信证书失败、密文重复提交、接收站重启后的交接、未领取完的对象停止可用以及既有收讫记录的复核。`npm run acceptance:handover` 运行新增的双人同工作站证书场景：派案、交班、授权撤销、原票失效、替班者接续与重试，并核对双方案件清单、收件日记和本地文件互不混入。两个验收都启动实际服务和收件程序，在独立临时目录验证。

验收启动实际服务和收件程序，在独立临时目录验证不可信证书失败、密文重复提交、接收站重启后的交接、未领取完的对象停止可用以及既有收讫记录的复核。

## 登记与发件

先用 `fingerprint --cert <文件>` 计算证书 SHA-256 指纹。通过 `admin enrol --database <库> --input <JSON>` 登记 `operator`、`institution`、`role` 和 `fingerprint`。角色为 `sender` 或 `recipient`。同一经办人可登记多个证书。登记不改变证书本身的链验证，撤销指定登记后既有 TLS 连接也不能再使用该证书办理请求。撤销命令是 `admin disable`，输入含 `fingerprint`。

使用 `admin create` 建立跨机构通道。输入含 `route`、`sender`、`recipient`、`purpose`、`sealingKey`、`maxLifetimeMs`、`enabled`，可选 `collectionMode`。用途为 `review` 或 `verification`。`collectionMode` 为 `channel`（默认）时保留明确的普通通道：登记到通道收件经办人名下的合格证书仍可领取该通道的全部报告，旧客户端无需改动。设为 `case` 时进入个案授权模式：工作站证书只证明通信端合格，每个交接件（个案）必须另有绑定到实际经办人的派案授权才能被看到、领取和确认。`admin revise` 同样接受可选 `collectionMode`，切换随新版本生效。收件人将标准 base64 编码的 X25519 SPKI DER 公钥交给管理员，私钥由收件方保管。使用 `admin revise` 传入通道编号、`expectedRevision` 及更新后的用途、公钥、最长有效期和可用性。通道两端的身份始终由创建记录确定。修订要求当前版本匹配，生效后旧版本中尚无正式收讫的包不能再领取。

## 个案收件授权与交班

合作医院只有一个登记的收件工作站（一张 mTLS 证书，登记为通道的收件经办人，例如 `station`），院内按个案分派复核人员。证书通过只说明请求来自合格通信端；实际经办人是同机构内的 `recipient` 操作员（可以没有自己的证书），由值班员用独立凭据授权。

- `admin handler --database <库> --input <JSON>` 登记经办人，输入含 `handler`、`institution`（可选 `name`）。返回 `handlerToken`（32 位小写十六进制），是该经办人列自己案件清单的独立凭据，需安全转交给本人，不写入工作站公共配置。`admin disable-handler --input {"handler":"ana"}` 停用经办人令牌，并立即撤销其全部在效个案授权。
- `admin assign --input <JSON>` 派案，输入含 `delivery`（交接编号）、`handler`（经办人）、`workstation`（工作站证书 SHA-256 指纹），可选 `grant`（自定义 32 位十六进制授权号，默认随机生成）。授权令牌 `grant` 同时绑定该个案、经办人和工作站证书；返回值含 `grant`、`status:"active"`。同一经办人对同一件已有在效授权时重复派案返回原授权。
- 个案模式下 `POST /v1/deliveries/:id/claim` 的请求体除 `claim` 外必须带 `grant`。领取票（lease）记录实际经办人 `operator` 与出示的工作站证书 `credential` 以及 `grant`；同一工作站证书上的两名经办人因此产生可区分的领取证据，而任何人的操作都不会为另一经办人创建授权。
- `GET /v1/deliveries` 带请求头 `X-Handler-Token: <handlerToken>` 时，只返回该经办人在当前工作站证书上处于 `active` 授权的案件；不带该头时保持工作站/通道主体验证视图。`call --handler-token <令牌>` 与 `collect --grant <授权号>` 分别在命令行提供这两个凭据。
- `admin revoke --input {"grant":"<授权号>"}` 撤销个案授权（可选 `reason`）。授权一旦 `revoked` 或因交班变为 `transferred`，其名下尚未过期的领取票在下载和提交收讫时立即被拒绝（`grant_revoked`，HTTP 403），不需要等 30 秒票据到期；已经持久记录的收讫仍按原票、原摘要和同一结果重试，不受事后撤销影响。
- `admin handover --input <JSON>` 打通派案、领取与接续：输入含 `delivery`、`from`、`to`，可选 `reason`（默认 `shift-handover`）和 `grant`。它把原经办人的在效授权置为 `transferred` 并记录 `replacement`，为替班者建立（或复用）绑定同一工作站的 `active` 授权；不修改、不删除任何领取票、下载记录或事件。原经办人已领到甚至已验好并持久保存、但交接站未收到确认的事实完整保留为 `ana` 名下证据，不会被默认为替班者的授权；替班者凭新授权重新领取并完成，其票据与收讫归属 `bo`。
- `GET /v1/deliveries/:id/assignments` 返回该件的 `mode`、全部授权（经办人、状态、撤销原因、接替授权）和全部领取票（`operator`、证书指纹、时间、下载/完成状态与结果），用于分清哪份接收证据属于原人、哪份属于替班者。`admin reconcile` 的输出增加 `grantCount` 与 `grants`，并校验领取票与授权的绑定。
- 收件工具的本地日记按 `(端点, 证书指纹, 授权分区, 交接编号)` 隔离：同一工作站证书上的不同经办人使用各自的 `--journal` 和 `--out` 目录时，本地可用文件与恢复状态互不混入；旧日记自动迁移到空授权分区，原有普通通道恢复行为不变。

`npm run acceptance:handover` 在真实服务与 CLI 进程上用同一张工作站证书的 `ana`、`bo` 两名合成经办人完成：两人各自的案件清单互不可见对方案件；ana 完成第 1 件、bo 完成第 2 件；第 3 件由 ana 领取、下载并用 `open` 验好持久保存但未提交收讫；值班员交班给 bo 后，ana 未过期票据的下载、收讫、重新领取和 `collect` 重试全部被拒且不产生输出文件；bo 凭新授权领取、保存、确认并重试成功；最后核对双方清单、`assignments` 证据归属、日记行和本地文件哈希。

发送方经 HTTPS 获取通道描述并保存为本地 JSON。用 `seal --route <描述文件> --input <报告> --out <密文文件> --expires <UTC毫秒>` 生成待发件。可传入 32 位小写十六进制 `--request`，默认生成随机值。每次业务提交持有同一密文文件用于重试。原文上限 256 KiB，包头绑定通道、通道版本、提交号、用途、收件公钥指纹及有效截止时间。密文封装使用临时 X25519 密钥、HKDF-SHA-256 与 AES-256-GCM。服务端在未知正文的条件下核对包结构、摘要、当前通道和提交身份。

## HTTPS 请求

`call` 可发起协议请求，指定 `--address`、`--cert`、`--key`、`--ca`、`--path`，写入时另加 `--method POST --input <JSON>`。可通过 `--out` 保存成功响应。读取和写入都按证书查经办人权限，所有响应禁止缓存。写操作使用 UTF-8 `application/json`，请求体上限 360 KiB。API 的操作编号为正整数，错误响应带 `error` 和 `message`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /v1/routes` | 查询当前经办人可见通道，支持 `after` 和 `limit`。 |
| `GET /v1/routes/:route` | 取得当前通道用途、收件公钥、最长有效期与版本。 |
| `GET /v1/routes/:route/backlog` | 按版本查询等待、领取中、历史授权下载和终态数量。 |
| `POST /v1/deliveries` | 上传整个密文包。同身份同原件重试返回原交接编号，改包复用提交号失败。 |
| `GET /v1/deliveries` | 按编号倒序分页，`after` 为上一页的 `next`，`limit` 至多 100。带 `X-Handler-Token` 头时只列该经办人在本工作站上的在效授权案件。 |
| `GET /v1/deliveries/:id` | 读取当前交接状态及密文摘要。 |
| `GET /v1/deliveries/:id/history` | 按事件编号正序查询，继续查询时把 `next` 传给 `after`。 |
| `GET /v1/deliveries/:id/assignments` | 读取个案模式下的授权链与逐张领取票的经办人归属证据。 |
| `POST /v1/deliveries/:id/claim` | 指定 32 位小写十六进制 `claim`，开启至多 30 秒的领取票；个案模式（`collectionMode:"case"`）还必须带 32 位十六进制 `grant`。 |
| `GET /v1/deliveries/:id/content?lease=...` | 使用前一步领取票下载密文和摘要。 |
| `POST /v1/deliveries/:id/receipt` | 提交 `lease`、`envelopeDigest` 和 `outcome`。已核对取得为 `accepted`，无法开封可明确记为 `unreadable`。 |
| `POST /v1/deliveries/:id/withdraw` | 发件方撤回尚未终结的交接，提交 `reason`，取值 `superseded-copy`、`wrong-context` 或 `sender-request`。 |

领取票绑定工作站证书、交接编号以及个案授权（如有）。票据过期、证书撤销或个案授权被撤销/交班转移后，该票不能再下载或确认；交接仍可用时，另一个合格经办人凭自己的在效授权可以重新领取，此前的授权记录和领取证据保留。下载日志证明服务批准释放，并不证明远端已保存文件。收讫和撤回是互斥的提交状态。已经发出的文件可能位于收件设备，撤回操作限制后续服务端领取。已签收结果支持原证书、原票据、原摘要和同一结果重试；已持久记录的收讫不因授权事后撤销而失效。

## 收件、恢复与对账

可用 `collect --address <服务地址> --cert <证书> --key <TLS私钥> --ca <CA> --opening-key <解封私钥> --journal <本地日记库> --delivery <交接编号> --out <目标文件>` 一次完成领取、核验、保存与收讫；个案模式通道另加 `--grant <个案授权号>`。目标文件以仅当前系统用户可读写的权限创建。收件日记不会存入正文或密钥。同一张工作站证书上的不同经办人应使用各自的日记库与输出目录；日记按授权分区，不会把两人的恢复状态或文件路径混在一起。出现请求中断，用同一证书、地址、库、输出位置和授权再次执行。若文件已核验且已持久保存，工具按原领取票补办收讫。旧票失效而交接仍可用时，重新领取并确认原内容；若个案授权已被撤销或交班转移，重试会以 `grant_revoked` 失败，需由值班员交班后使用替班者的新授权。如果本地已有无关文件，收件停止并保护已有文件。

也可以手工下载后使用 `open --input <下载响应文件> --key <解封私钥> --out <目标文件>`。核验及保存成功后再提交收讫。管理员可执行 `admin history` 查登记和交接操作，使用 `admin reconcile --database <库> --delivery <交接编号>` 核对存储摘要、历史通道、领取票、事件与终态是否一致。对账只读取当前库里的持久证据，发现不一致时报告异常且以非零状态退出。
