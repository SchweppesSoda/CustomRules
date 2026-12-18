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

- 代理出口优先显示中文短名，例如“美国 · 洛杉矶”。地区与城市同名时只显示一次。未收录的地区优先显示两位代码，城市保留原名。服务区统一使用两位地区码，分别取自各服务的响应。
- 两侧的毫秒值分别是请求百度首页和 Cloudflare 探测地址的耗时。收到 HTTP 错误时显示状态码，无响应且用满两秒时显示“超时”，其他请求异常显示“请求失败”。
- 出口默认查询 IPv4：先请求 `https://my.123169.xyz/v1/info`（[clash-ip-checker 采用的 IPPure 镜像](https://github.com/tombcato/clash-ip-checker/blob/docker/core/sources/ippure.py)），失败再尝试 `my.ippure.com/v1/info`，最后使用原 ip-api HTTP 备用接口。所有响应仍必须校验为 IPv4，不能仅依赖域名的地址族。均失败时显示 `IPv4 未知`，不回填 IPv6、不继续服务检测。
- IPPure 同一次响应提供 IP、ASN、组织、地区、住宅属性、评分。ip-api 备用响应会清空住宅属性和评分，不沿用其它 IP 的评分。`isResidential` 只表示住宅分类，不证明“原生 IP”。[IPPure 官方说明](https://ippure.com/faq)不计算 IPv6 的 IPPure 系数。
- IPv4 查询约束只针对出口信息：Egern 公开的 `ctx.http` 没有逐请求指定地址族的参数，影视 / AI 仍通过指定策略连接原站点，不能保证各站请求均为 IPv4，结果不应当作已确认的“IPv4 解锁”。模块不修改全局 IPv6 或 DNS 设置。
- IPPure 风险分低于 40 为低风险，40 至 69 为中风险，70 至 100 为高风险。条形长度随分数增加。缺失、类型错误或超界显示“无评分”。评分仅供参考。
- `✓` 表示页面可达，紫色地区码表示服务报告的地区。两者均无法确认播放、登录或订阅权限。“受限”表示服务明确限制该地区。“部分”表示 Netflix 的一个样本片目返回 404，另一个可达。
- 无法确认服务状态时显示验证、连接、超时、限流、跳转、HTTP 状态码、空响应或解析提示。未取得代理 IPv4 或已关闭探测时，服务区直接说明原因。

## 服务探测依据

- 所有服务最多请求四跳，总预算 7 秒，单跳最多 4 秒。只跟随本站 HTTPS 域名内跳转，每一跳保留原策略、不带 Cookie；环路、跨站和降级到 HTTP 不继续请求。
- Netflix 检查两个片目页面的站点标题和片目 ID；Disney+ 检查页面标题及地区字段，或明确的 `inSupportedLocation`；TikTok 从首页解析地区字段，兼容转义 JSON 和带后缀的地区值。正常页面引用 `captcha` 库不等于验证拦截；只有验证页标题、明确挑战结构或短页面的可见提示才判为验证。
- GPT / Claude 使用各自 `/cdn-cgi/trace`，只返回地区证据；Gemini 使用首页内嵌地区数据，缺少地区字段时仅在识别到应用壳标记后报告页面可达。未维护一份假定永久有效的国家封禁列表，也不把地区结果改写成绿色“解锁”。专项接口参考：[subs-check 平台检测源码](https://github.com/beck-8/subs-check/tree/master/check/platform)。

## 刷新与缓存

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
