# 冷链证据网关

设备经过多个接力站时，记录可能在断线后成批补发。网关核验设备签名与区段授权，收齐封签承诺的采样，记录站点见证，并按温湿度和监测间隔判断一张运单能否交接。始发站签发单次放行凭据，目的站核销。区段争议、凭据和核销结果可按运单查询。

承运系统每天会重复使用同一批外部运单号。网关把注册表中每条运单登记视为一次**实际运输**：`id` 是口岸报文里的外部运单号（允许跨天重复），`transportId` 是这次运输唯一、稳定、可写入签名与凭据的独立身份。升级探头用 `coldchain.evidence.v2` 签名并显式携带 `transportId`；旧设备已经签出的 v1 报文保持原签名不可重签，在兼容期内按签名时间与登记窗口归属，无法唯一归位的来件进入**归属待核**，由具备 `attribute` 权限的操作员凭完整原始证据确认归属。

## 运行

使用 Node.js 22.23.4 和 npm 10.9.9。运行时依赖 Node 自带的 HTTP、密码学和 SQLite 模块。

```sh
npm test
npm run build
npm run acceptance
npm start -- --config ./registry.json --database ./ledger.sqlite --port 8080
```

`npm run acceptance` 在环回地址启动服务，用 `samples/reuse.js` 合成“两位业务员分别登记同一运单号、旧 v1 补报与新 v2 签名并存、一笔重叠窗口来件经授权归属解除待核、两票各自封签/见证/放行”的完整场景，临时生成合成运单、站点登录凭据和设备签名密钥，结束后清理数据库。原单运输的配置生成示例仍见 `samples/route.js`。日常部署应为服务配置受控的本地 SQLite 目录及限权的文件访问。服务监听 `127.0.0.1`，对外接入时由部署方提供 TLS 终止、连接限额和来源网络控制。服务依赖各站为设备与网关维持可靠时钟，凭据签发和到期使用网关时钟。

## 登记配置

注册表是 UTF-8 JSON，顶层字段为 `version`（当前为 1）、`futureSkewMs`、`maxPermitTtlMs`、`sites`、`devices`、`operators`、`shipments`。所有时间都是 UTC Unix 毫秒。标识符由 1 到 64 个 ASCII 字母、数字、短横线或下划线组成，首字符须是字母或数字。可运行的配置生成示例见 `samples/route.js`（单票）与 `samples/reuse.js`（同号两票）。

| 项目 | 字段和含义 |
| --- | --- |
| 站点 | `sites` 每项是一个站点标识符 |
| 设备 | `id` 和 `publicKey`，公钥是无填充 base64url 的 Ed25519 DER SPKI；同一设备可被多次运输的区段引用（例如连续两天同一探头、换班重叠窗口） |
| 操作员 | `id`、`site`、`tokenHash`、`capabilities`。`tokenHash` 是 Bearer 凭据原文的十六进制 SHA-256，使用私下分发的高熵凭据。能力为 `witness`、`issue`、`redeem`、`inspect`、`attribute` 之一或多个；`attribute` 是人工归属确认所需的明确权限 |
| 运单 | `id`、可选 `transportId`、`policy`、`legs`。`id` 是承运外部运单号，**允许在多条运单记录中重复**；`transportId` 是一次实际运输的唯一身份，必须全局唯一，缺省时回退为 `id`（仅适用于该外部号当前只有一票的旧注册表）。每段包含 `id`、`deviceId`、`from`、`to`、`startsAt`、`endsAt`，依运输顺序首尾相接 |
| 温控策略 | `minTemperatureMilliC`、`maxTemperatureMilliC`、`minHumidityMilliPct`、`maxHumidityMilliPct`、`maxGapMs`。温度用千分之一摄氏度，湿度用千分之一百分点 |

设备身份绑定公钥。每段到达站须配置 `witness`，始发站须配置 `issue`，最终到达站须配置 `redeem`。运输站点中具有 `inspect` 的操作员可读运单证据；具有 `attribute` 且所属站点属于该运输路线的操作员可确认待核归属。运行账本绑定注册表的内容，重开时允许字段和无序清单重排；账本中的证据、见证、凭据与审计均以 `transportId` 为键，外部运单号只存在于报文、凭据证明与展示字段中。SQLite 数据库及设备私钥应由各自的服务账户保管。

## 设备消息

设备提交包含 `statement` 和 `signature` 的对象。签名文本以 `coldchain-gateway:signed-envelope:v1` 加一个换行开头，后续为以下字段顺序的紧凑 JSON：

```
protocol, shipmentId, legId, deviceId, kind, capturedAt, payload
```

`protocol` 为 `coldchain.evidence.v1`。采样的 `kind` 为 `sample`，`payload` 字段顺序为 `seq`、`temperatureMilliC`、`humidityMilliPct`。序号从零开始，最大为 4095，采样时刻允许落在区段端点。封签的 `kind` 为 `seal`，`payload` 字段顺序为 `sampleCount`、`manifest`。封签时刻不得早于区段结束，所声明的 1 到 4096 条采样覆盖从序号零开始的连续区间。

升级探头使用 `coldchain.evidence.v2`，签名文本以 `coldchain-gateway:signed-envelope:v2` 加换行开头，紧凑 JSON 字段顺序为：

```
protocol, shipmentId, transportId, legId, deviceId, kind, capturedAt, payload
```

其中 `shipmentId` 仍是口岸外部运单号（可重复），`transportId` 必须等于注册表中本次运输的唯一身份；签名覆盖该字段，网关据此把新报文直接、唯一地送入对应运输。v1 报文永远按原字节验签与保存，网关不会、也不能替旧设备重签或补字段。

签名在完整 UTF-8 文本上使用 Ed25519，`signature` 是无填充 base64url。消息摘要是同一文本的十六进制 SHA-256。清单摘要取以下文本的 SHA-256：`coldchain-gateway:leg-manifest:v1`、换行、按序号排好的各条采样消息摘要，每条摘要后有一个换行。请求外层 JSON 的空白和对象字段顺序可不同。重复字段、超出范围的值和未知字段会被拒绝。

### 同号运单的归属判定

收到 v1 报文时，网关先用设备签名与注册表确定候选运输：外部 `shipmentId` 相同，且报文的 `(legId, deviceId)` 是该运输已登记区段。随后用签名的 `capturedAt` 与各区段窗口收窄：采样须落在 `[startsAt, endsAt]` 内，封签时刻不得早于 `endsAt`。

- 候选唯一（含签名时刻只落在一个窗口）：按原流程验窗、入库、争议与温控判断，行为与单票时代完全一致。
- 升级 v2 报文：以签名内的 `transportId` 为准直接路由，不再做外部号消歧。
- 两个及以上运输都可能是归属（典型为换班重叠窗口内的合规补报）：报文不进入任何一票的区段证据，而是原样存入归属待核（`POST /v1/messages` 返回 202 `attribution_pending`，响应含 `digest` 与候选 `transportId`），并向每个候选运输的审计写入 `attribution_pending`。**序号是否缺失、槽位是否为空、设备最后接入哪个站都不参与归属判定。**
- 待核来件可由持 `attribute` 能力且站点属于目标运输路线的操作员确认：`POST /v1/shipments/S/attributions`（`S` 用目标 `transportId`）或 `POST /v1/attributions`（体含 `transportId`），体为 `{requestId, digest, note}`。网关在一个事务内把**原始签名报文**按首次接收时间送入所选运输的正常收件流程（可能成为 canonical 或首个矛盾），写入不可变归属决定与审计；确认请求按 `(operator, requestId)` 幂等重放。确认不能修改、替换或重签已收报文；目标必须是该来件的候选之一。已归属报文的再次补发返回原证据的 `duplicate` 回执。
- 待核队列与原始证据：`GET /v1/attributions/pending?limit=`（需 `attribute`）、`GET /v1/attributions/D`（`attribute`，或候选路线站点上的 `inspect`）返回待核记录、候选运输、逐字原始信封与归属决定。

封签可先于采样抵达。相同消息补发沿用首次接收时间。带有效签名的同槽矛盾、封签遗漏已收采样、封签之后送来声明范围外的采样会形成首个可核验的区段争议，并关闭该区段的后续新收件。无效签名或设备越权无法修改区段状态。只有清单匹配后才评估温湿度和时间完整性，采样时刻须按序号非递减，起讫两端也计算在监测间隔内。

## HTTP 接口

所有写入接口接收最多 8 KiB 的 UTF-8 `application/json`。操作员请求使用 `Authorization: Bearer …`。下表中的 `S` 为运输引用：优先是本次运输的 `transportId`，也可以是只对应一票运输的外部运单号；当同一外部号对应多票运输时，所有 `/v1/shipments/S…` 接口返回 409 `waybill_ambiguous`，响应 `candidates` 给出各候选的 `transportId`、路线与窗口，调用方应改用 `transportId` 或精确凭据。`L`、`P`、`D` 分别为区段、凭据标识符和消息摘要。

| 操作 | 路径 | 内容或权限 |
| --- | --- | --- |
| POST | `/v1/messages` | 签名消息。首次保存返回 201，确认已有消息返回 200，首次保存矛盾并暂扣返回 202，**归属歧义待核返回 202 `attribution_pending`**，关闭后收到其他新消息返回 409 |
| GET | `/v1/waybills/W` | 按外部运单号列出全部候选运输的 `transportId`、区段设备与窗口；需 `inspect` 或 `attribute` 且操作员站点属于候选路线 |
| POST | `/v1/shipments/S/legs/L/review` | 到达站见证，提供 `requestId`、`sealDigest`、`decision`（`approve` 或 `hold`）和 `note`。暂扣见证须说明理由；需 `witness` |
| POST | `/v1/shipments/S/permits` | 始发站申请签发，提供 `requestId` 和 `ttlMs`，最短 1000 毫秒；需 `issue` |
| POST | `/v1/shipments/S/permits/P/redeem` | 目的站核销，提供 `requestId`；需 `redeem`。`S` 歧义但 `P` 是确切凭据时，按 `P` 绑定的原运输办理 |
| GET | `/v1/shipments/S` | 运输状态、当前区段缺口和阻塞原因；响应含 `transportId`、`shipmentId`（等于 transportId）与 `waybillId`；需 `inspect` |
| GET | `/v1/shipments/S/permits/P` | 凭据现状、签发时的固定依据及实际核销回执；`S` 歧义时同样可凭 `P` 定位；需 `inspect` |
| GET | `/v1/permits/P` | 不依赖外部运单号的精确凭据查询；需对该凭据所属运输有 `inspect` |
| POST | `/v1/permits/P/redeem` | 凭确切旧凭据在原运输核销；需目的站 `redeem`，凭据仍须可用且证据未变 |
| POST | `/v1/shipments/S/attributions` | 把待核摘要 `D` 确认到路径 `S` 所指运输，体为 `{requestId, digest, note}`；需 `attribute` |
| POST | `/v1/attributions` | 同上的顶层资源，体额外含 `transportId` |
| GET | `/v1/attributions/pending?limit=` | 待核队列（默认 25，上限 100）；需 `attribute` |
| GET | `/v1/attributions/D` | 待核记录、候选、逐字原始信封与归属决定；需 `attribute`，或候选路线站点的 `inspect` |
| GET | `/v1/shipments/S/legs/L/evidence` | 按槽位读取区段原始签名证据。封签占槽位 -1 |
| GET | `/v1/shipments/S/legs/L/evidence/D` | 按消息摘要查询原始证据，包括导致暂扣的首个矛盾消息；需 `inspect` |
| GET | `/v1/shipments/S/audit` | 按事件 ID 读取操作审计（含 `attribution_pending`、`attribution_resolved`）；需 `inspect` |

见证必须绑定区段已核验的封签，且一旦登记便固定。正向见证只证明现场核验，温控或缺测违规仍会阻止整车签发。每个运输限一张可使用的凭据，凭据到期可重新申请，同一张凭据从到期时刻起无法核销。成功核销后该运输交接结束；同号的另一票运输拥有独立的凭据与回执，互不影响。见证、签发、核销和归属确认的首次成功返回 201，同一操作员用相同请求重试返回 200。签发的重试读出原凭据的当前状态，核销的重试读出原回执，归属确认的重试读出原决定及其收件结果。

签发时的依据包含运输身份（`transportId` 与外部 `waybillId`）、各段封签摘要、序号清单承诺、温控结论、见证及适用策略，依据摘要进入凭据的固定证明并参与离线重算。之后出现可核验的争议会撤销尚未核销的凭据。若交接已完成，运输保留原来核销并另记争议。分页接口接受开区间起点 `after` 和页大小 `limit`，分别返回区段槽位或审计事件 ID 类型的 `nextCursor`。在收件尚未关闭的区段，较低槽位可能在翻页后补到，需要从头重新读取或等封签核验后读取完整清单。

## 模块

`src/wire` 负责消息格式（v1/v2 签名规范）、设备与站点身份范围以及同号运单的候选解析。 `src/chain` 负责区段拼接、争议、温控判断、见证和归属待核/确认（`intake.js`、`attribution.js`、`attestation.js`、`observations.js`）。 `src/release` 负责签发、证明、核销与离线复核。 `src/local` 管理 HTTP 与 SQLite 持久化（账本以 `transportId` 为键，含 `attribution_pending` 与 `attribution_decisions` 表）。一项造成凭据撤销的来件、归属确认及其证据入库和相关审计在同一 SQLite 事务中保存，重启后可以凭原请求重新确认操作结果。

## 离线复核

按凭据查询结果摘取 `permit` 和 `proof`，将各区段的原始证据页中的 `evidence` 数组按区段标识符归集到同一对象的 `evidence` 字段。使用签发时的可信注册表运行以下命令。

```sh
npm start -- --config ./registry.json --verify ./audit-bundle.json
```

复核程序验证原始设备签名（含 v2 显式运输身份）、采样序号、清单、温控结论和已登记的见证身份，校验证明中的 `transportId`/`waybillId` 与注册表一致，并重算签发依据摘要。经归属确认入库的 v1 证据按其凭据所属运输逐段校验；归属决定本身保存在在线账本与审计中。签发和见证记录来自可信网关导出，摘要用于交叉复核内容。凭据当前是否可使用、是否已核销及是否存在之后到达的争议，由在线网关确认。
