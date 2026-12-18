# 实测教训台账（判据回流机检源）

> 本文件是 artex-port 体系的**执行依据之一**，不是普通记录。
> 每条实测教训必须标注 `[已回流]` 且给出回落的判据文件+行；标 `[未回流]` ⇒ 机检 FAIL。
>
> 纪律来源：复盘经验（"发现→回流→防复发"闭环）。
> 机检：`python tools/check_lesson_reflow.py <本文件>`

---

## L-001 · SQLi 认证绕过必须带命中邮箱 [已回流]

- **实测发现**：`useremail=' -- `（裸注释符、无邮箱前缀）仅返回 200「Wrong credentials」，不命中账号；
  `useremail=admin@example.com' -- `（命中邮箱 + 引号闭合 + 注释符）才返回 302 + Set-Cookie + 后台正文。
- **踩坑实证**：全链 chain worker 读旧判据（裸 `' -- `），把已确认漏洞误判为 lead（历史踩坑）。
- **回流位置**：
  - `vuln-test\WRAPPER.md` §判据6
  - `vuln-test\SKILL-METHOD.md` §7
- **回流验证**：修正后重跑 confirmed=1 / EGRESS 10/10 PASS（复测通过）。

## L-002 · OR 恒真形态被 WAF 拦截 [已回流]

- **实测发现**：`useremail=' OR '1'='1--`、`OR 1=1` 等恒真形态被雷池 SafeLine 403 拦截；
  注释符 `' -- ` 形态不被拦，直达应用。
- **回流位置**：
  - `vuln-test\WRAPPER.md` §判据6（"OR 恒真被 WAF 拦不选"）
  - `vuln-test\SKILL-METHOD.md` §7（同上）
- **回流验证**：L-001 重跑时 OR 变体记 GAPS=not-tested(WAF403)，未作为首选。

## L-003 · "匿名也可访问"不是功能级授权缺陷 [已回流]

- **实测发现**：`/admin/index.php` patient 访问 302+后台正文，但匿名同样命中 ⇒
  属"无鉴权暴露"（未授权访问），不是"低权限越过高权限"的功能级授权缺陷；**2026-12-18 修正（见 L-006）**：应单列 `type=unauth-access` 的 confirmed，不降 lead。
  `?action=view&id=2` 同理（匿名可读，非 IDOR）。
- **回流位置**：
  - `authz-test\WRAPPER.md` §功能级授权判据（baseline/proof/control 含匿名对照，control 命中即降级）
- **回流验证**：authz 实测 2 条均 lead，未误报 confirmed（复测通过）。

## L-004 · 验证 302 不开 follow-redirects [已回流]

- **实测发现**：跟随重定向会看不到原始 302，无法区分"登录态跳转"与"普通 200 页面"。
- **回流位置**：
  - `vuln-test\WRAPPER.md` §判据6
  - `vuln-test\SKILL-METHOD.md` §7
- **回流验证**：L-001 重跑 proof HTTP=302 Found 原始状态在盘。

## L-005 · control 被 WAF 拦时应换干净对照，不降级 proof [已回流]

- **实测发现**：`' AND 1=2 -- ` 作 control 被 WAF 403，不能用作对照；
  应改用"正常账号 + 错误口令"（200 Wrong credentials）作干净阴性对照。
- **回流位置**：
  - `vuln-test\WRAPPER.md` §判据6（三件套 + baseline/control 阴性要求）
- **回流验证**：L-001 重跑 baseline=200 账号不存在、control=200 Wrong credentials，均阴性，confirmed 成立。

## L-006 · 匿名可访问高权限端点应记 unauth-access confirmed（L-003 修正）[已回流]

- **实测发现**：`/admin/index.php` 匿名（无会话）访问返回 200+后台正文 = **未授权访问**（`type=unauth-access`）confirmed；即使低权限 patient 也能访问，也不应因为"不是功能级授权缺陷"而降为 lead 丢弃。
- **回流位置**：
  - `authz-test\WRAPPER.md` §功能级授权判据 / §7
  - `authz-test\METHOD.md` §7
- **回流验证**：与 `authz-test` 匿名对照判据一致（proof=匿名访问后台正文；control=匿名访问受保护不存在路径应被拒）；人工复核不误报 confirmed。

---

## 回流状态汇总（机检读此区）

| 编号 | 状态 | 回流文件数 |
|---|---|---|
| L-001 | 已回流 | 2 |
| L-002 | 已回流 | 2 |
| L-003 | 已回流 | 1 |
| L-004 | 已回流 | 2 |
| L-005 | 已回流 | 1 |
| L-006 | 已回流 | 2 |
