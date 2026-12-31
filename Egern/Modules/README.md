# 网络诊断雷达

入口：[NetworkRadar.yaml](NetworkRadar.yaml)，脚本：[NetworkRadar.js](NetworkRadar.js)。
模块与两个脚本入口都跟随 `main`。订阅地址直接使用文件路径，无需添加版本参数。

## 布局与检测

`RADAR_LAYOUT` 默认跟随桌面小组件尺寸，也可手选 `small`、`medium` 或 `large`。所有字段保持单行，超宽截断。

| 尺寸 | 显示内容 |
| --- | --- |
| 小号 | 代理出口、请求耗时、落地、策略、IPPure 风险分与六项探测。NF、DP、TK 分别代表 Netflix、Disney+、TikTok，GPT、CL、GM 分别代表 ChatGPT、Claude、Gemini。 |
| 中号 | 左侧蓝色为本地直连，右侧青色为代理出口。两列对照请求耗时、公网地址、位置等信息。下方显示出口属性和风险分，六项服务各自列出名称和结果。 |
| 大号及超大号 | 双列补充网关、信息来源。服务区分两行展示影视与 AI，并标明检测时间。 |

直连固定使用 `DIRECT`。代理出口和六项服务共用 `RADAR_POLICY`，默认值为 `Proxy`，须在当前配置中存在。检测不会自动跟随各业务分流组。

- 雷达只通过 HTTPS 发起请求。代理出口通过同一策略查询 IPPure 和 [ipwho.is](https://ipwhois.io/documentation)。后者用 `lang=zh-CN` 查询自身观察到的出口，URL 中不传入 IPPure 地址。只有查询成功且两个有效 IPv4 完全一致时，才采用中文国家和城市名。同名时只显示一次。
- ipwho.is 超时、限流、出口不一致或缺少中文地名时，缺失字段回到 IPPure 的结果。国家名优先利用系统 `Intl.DisplayNames` 和 IPPure 地区码显示中文，系统不支持时保留地区码。城市保留原文。服务区使用两位地区码，分别取自各服务的响应。
- 本地直连用 `DIRECT` 请求 [vivo HTTPS 探测地址](https://wifi.vivo.com.cn/generate_204)，仅返回 204 时显示耗时。登录页或重定向等其他响应显示状态码。代理出口仍请求 [Cloudflare 探测地址](https://cp.cloudflare.com/generate_204)。两侧均以毫秒显示 HTTPS 请求耗时，无响应用满两秒时显示“超时”，其他请求异常显示“请求失败”。
- 出口、ASN、组织、住宅属性与评分取自同一份 IPPure 响应。优先查询 [IPv4 镜像](https://my.123169.xyz/v1/info)，未取得有效 IPv4 时再查[官方接口](https://ippure.com/MyIP-Info-API)。`isResidential` 只表示住宅分类。[IPPure 官方说明](https://ippure.com/faq)不计算 IPv6 的 IPPure 系数。
- 两个 IPPure 入口均不可用时，保留 ipwho.is 独立返回的 IPv4、ASN 和组织，来源显示为 `ipwho.is`，不显示未经比对的地名、住宅属性和评分。所有来源都未返回有效 IPv4 时显示“IPv4 未知”，跳过服务探测。
- IPv4 查询约束只针对出口信息：Egern 公开的 `ctx.http` 没有逐请求指定地址族的参数，影视 / AI 仍通过指定策略连接原站点，不能保证各站请求均为 IPv4，结果不应当作已确认的“IPv4 解锁”。模块不修改全局 IPv6 或 DNS 设置。
- IPPure 风险分低于 40 为低风险，40 至 69 为中风险，70 至 100 为高风险。条形长度随分数增加。缺失、类型错误或超界显示“无评分”。评分仅供参考。
- `✓` 表示页面可达，紫色地区码表示服务报告的地区。两者均无法确认播放、登录或订阅权限。“受限”表示服务明确限制该地区。“部分”表示 Netflix 的一个样本片目返回 404，另一个可达。
- 无法确认服务状态时显示验证、连接、超时、限流、跳转、HTTP 状态码、空响应或解析提示。未取得代理 IPv4 或已关闭探测时，服务区直接说明原因。

## 服务探测依据

- 所有服务最多请求四跳，总预算 7 秒，单跳最多 4 秒。只跟随本站 HTTPS 域名内跳转，每一跳保留原策略、不带 Cookie；环路、跨站和降级到 HTTP 不继续请求。
- Netflix 检查两个片目页面的站点标题和片目 ID；Disney+ 检查页面标题及地区字段，或明确的 `inSupportedLocation`；TikTok 从首页解析地区字段，兼容转义 JSON 和带后缀的地区值。正常页面引用 `captcha` 库不等于验证拦截；只有验证页标题、明确挑战结构或短页面的可见提示才判为验证。
- GPT / Claude 使用各自 `/cdn-cgi/trace`，只返回地区证据；Gemini 使用首页内嵌地区数据，缺少地区字段时仅在识别到应用壳标记后报告页面可达。未维护一份假定永久有效的国家封禁列表，也不把地区结果改写成绿色“解锁”。专项接口参考：[subs-check 平台检测源码](https://github.com/beck-8/subs-check/tree/master/check/platform)。

## 刷新与缓存

为减少免费接口的请求量，已核对的中文地名最多缓存 5 分钟。每次仍向 IPPure 确认出口，只有网络、策略和 IPv4 都与缓存一致时才复用地名。更换出口或运行“立即检测”会重新查询。

普通组件每次运行重新查询出口 IP 和代理延迟；本地信息默认缓存 60 秒，服务结果按项缓存 600 秒，未知结果最多缓存 30 秒。缓存范围包含当前网络、指定策略及出口 IP；同名策略切换后，只要出口改变就重新检测。没有可靠的节点描述符 API，因此相同出口 IP 背后的节点变化无法区分。负载均衡策略可能让不同请求使用不同出口，此模块不保证这些请求固定到同一节点。

“网络诊断雷达 · 立即检测”跳过缓存并返回同一组件。关闭服务检测后不请求服务站点。Egern 本机使用 `NetworkRadar.v2.3` 区分缓存格式，这个键与脚本的下载地址相互独立。存储不可用时直接检测。IP 打码只影响显示，本机缓存仍含检测地址。

右上角通常显示本次运行时间。有服务结果来自缓存时，小号改为显示最早的服务检测时间，中号并列显示缓存时间与本次更新时间，大号在服务区单独注明最早检测时间。脚本通过 `refreshAfter` 请求一分钟后刷新，实际调度由 iOS 决定。模块和脚本的 `update_interval` 控制源码更新间隔。

## 维护边界与验证

本模块不修改分流规则、DNS、MITM、PO0 账号或官方白名单；PO0 上报由独立模块维护。已关闭的旧 IP 信息面板 / IPPure 不需要重新启用。

```text
node --test Egern/Modules/tests/network-radar.test.mjs
```

浏览器预览应覆盖正常、长字段、失败、混合及关闭状态，并在浅色 / 深色和不同组件高度下检查溢出与对齐。根容器按实际组件高度分配空间；字体、SF Symbols、截断和后台刷新还需在 Egern 设备上核对。

API 依据：[Egern JavaScript](https://egernapp.com/zh-CN/docs/javascript-api/)、[Widget DSL](https://egernapp.com/zh-CN/docs/configuration/widgets/)。
