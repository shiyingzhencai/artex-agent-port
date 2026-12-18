# 诊断纪律（DIAGNOSTIC-METHOD，按需读）

> 何时读：**仅当实测结果与预期不符**（无区分力/被拦/报错/无响应）时读；正常路径不读。

## 五步诊断

1. **观察**：逐字记实际结果与预期差。
2. **判断**：按下方 8 维分类。
3. **动作**：**只改一个变量**（方法/参数/身份/入口/时机），其他不动。
4. **结果**：结果跟着变量变→关键在该变量；不变→该路大概率不通。
5. **决策**：继续换变量；是否补方向/停手归 planner，不自行判阴性。

## 8 维失败分类（固定枚举）

`execution` / `environment` / `access` / `reachability` / `method` / `prerequisite` / `hypothesis` / `route_value`

**8 维 ↔ 老规则面 NEG-2 五类归因映射**（旧 s3-common 卡 L557，已归档；L558 第六行 environment-blocked）：8 维是诊断标签，落账仍用 NEG-2 五类，不并存两套归因枚举——
`access`→①鉴权类；`method` / `prerequisite`→②参数绑定类；`execution`→③真实异常类；`environment` / `reachability`→④拦截类或 environment-blocked（L558：405×N≥2 且 0 业务请求且无反代证据）；`hypothesis` / `route_value`→⑤判据无效。

## 证据五档 `evidence_tier`（固定枚举）

`observed`（一手实测原文）/ `inferred`（由已观察推导）/ `hypothesis`（待验证假设）/ `unknown` / `rejected`（已否定）

## 边界句

分类只用于诊断，不自动判阴性、不自动收口；是否继续/补方向/停手仍归 planner 的 frontier 硬底线与 Nday 轮次纪律。证据档 `observed` ≠ finding `confirmed`（confirmed 仍需三件套）；`evidence_tier` 不是旧 findings 的 `confidence`，也不是 T12 `evidenceLevel`。
