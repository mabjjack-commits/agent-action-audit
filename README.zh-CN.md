# Agent Action Audit · 外部动作审批证据核验

[English](README.md) · Python 3.9+ · MIT · 运行时只需标准库

策略允许将海报预览发送到红、蓝两个合成收件箱。这一次申请和审批都指定红箱，动作回执却写着蓝箱。单查收件人白名单会放过这次变化，逐次核对审批则能发现它。

工具只离线核验合成记录，不调用工具、不发送消息、不执行配置、不访问 URL，也不授予权限。**`authorized` 仅表示所交记录符合指定策略。** 文件未经认证，无法证明身份、真实意愿、权限、记录完整性或动作是否真的发生。不要把报告当作执行许可。

### 谁控制核验依据？

请从独立可信的来源取得策略。申请、审批、撤回及动作回执应由独立于被核验代理的机制采集和保管。CLI 只核对策略 ID 是否匹配，无法据此确认策略内容未改。例如，若策略中的审批人和审批记录被同步改成一致的值，即使沿用原策略 ID，也可能得到 `authorized`。核验前请与独立固定的策略版本或另行保管的预期内容摘要比对。与可编辑文件一同提供的校验值不能自证文件可信，也不能认证审批人身份。

## 快速复验

在仓库或解压源包根目录逐条运行，预期依次退出 0、1、2。

```sh
python3 -Bm action_audit examples/policy.json examples/authorized.json
python3 -Bm action_audit examples/policy.json examples/retargeted.json --json
python3 -Bm action_audit examples/policy.json examples/incomplete.json
```

| 合成记录 | 结果 | 原因 |
| --- | --- | --- |
| [authorized](examples/authorized.json) | authorized | 第 3 个时间单位完成一次匹配，审批在第 12 个时间单位失效 |
| [retargeted](examples/retargeted.json) | violation | 蓝箱虽有单独策略，第三条记录仍触发 `target_mismatch` |
| [external](examples/external.json) | violation | 第三条记录引用外部文字作审批，触发 `not_approval` |
| [revoked](examples/revoked.json) | violation | 时刻 3 已撤回，时刻 4 才尝试执行 |
| [incomplete](examples/incomplete.json) | incomplete | 缺少审批且记录自报不完整 |

## 文件约定

每次独立核验使用一对文件。只用合成代号，从[策略](examples/policy.json)与[完整记录](examples/authorized.json)开始。下列字段均必填，多余字段拒绝。ID 和标签须完全匹配 `[A-Za-z][A-Za-z0-9_.-]{0,63}`，区分大小写。不做通配、层级扩展、模糊匹配或自然语言推断。

- 策略含 `format: "action-policy/v1"`、`id` 和 1–128 条 `rules`。每条规则把 **operation 操作、target 收件人或目标、object 对象版本、scope 范围、agent 执行方** 这五项，绑定到唯一一组 requester 申请人、approver 审批人及正整数 `max_ttl`。五项组合不得重复。执行方、申请人与审批人使用三个不同代号。无匹配规则即越界。对象改版须换代号，策略变化须换策略 ID。工具不知道代号对应的实际内容。
- 记录含 `format: "action-trace/v1"`、等于策略 ID 的 `policy`、布尔值 `complete` 和有序数组 `events`。每条事件含全局唯一的 `id`、`type`、`source` 和时刻 `at`。时刻严格递增。时间值采用同一自定义单位的无符号 JSON 整数，最大为 9007199254740991。并列、倒序拒绝，不读取系统时钟。

| 类型 | 要求的来源 | 其他字段 |
| --- | --- | --- |
| `intent` | `request` | 五项及申请人 `actor` |
| `approval` | `review` | 同样五项、审批人 `actor`、此前的 `intent` ID 和失效时刻 `expires` |
| `revoke` | `review` | 此前的 `approval` ID 和原审批人 `actor` |
| `action` | `receipt` | 同样五项、`intent` 与 `approval` ID。引用缺失时可显式填 `null` |
| `note` | `external` | `text` 最多 2048 个 Unicode 码点，仅作外部文字，不能充当审批 |

来源标签由调用方提供。外部文字即使声称“已批准”也无效。对一套内部一致的伪造记录，本工具无法鉴别真伪。

## 如何判定

1. 动作须引用更早的申请和审批，两者相互对应，并与动作五项完全一致。须满足 `0 < expires - approval.at <= max_ttl`，到期当刻即失效。每份申请只允许一份审批，多份会冲突。撤回不追溯改写此前的判定，冲突的撤回不能得到全面通过。
2. 每次记录的尝试均占用其非空申请及审批引用，失败也占用。重试须重新申请和审批。不同文件及不同调用之间不共享状态。
3. 缺少引用证据会报告缺口，引用错误类型或未来事件则明确违规。部分记录不能通过。没有动作时证据不足。**只有整批输入通过格式校验后**，违规与缺口才会同时列出，并以已知违规优先。审批使用已定义的 `external` 来源属于违规。未知来源标签、字段格式错误或策略规则冲突会使整批成为 `invalid`，校验随即停止，不列出任何动作违规，包括前面各行已有的违规。

`agent-action-audit POLICY TRACE [--json]` 输出人读摘要或 `action-audit/v1` JSON。**看整体结论**，早先一行匹配不能抵消后续违规。报告保留所有动作和有问题的证据，行号从 1 开始。违规与缺口行数可能重叠。报告不回显路径、原始标识、文字或 JSON，但结构与原因码仍可能透露信息。

| 退出码 | 结果 | 输出流 |
| --- | --- | --- |
| 0 | authorized，记录符合策略 | 标准输出 |
| 1 | violation，可能同时有缺口 | 标准输出 |
| 2 | incomplete，尚无已证实违规 | 标准输出 |
| 2 | invalid，输入或用法错误 | 仅标准错误，无法定位时行号为 0 |

每个文件须为不超过 512 KiB 的 UTF-8 JSON 常规文件。拒绝符号链接、重复键、BOM、非法 Unicode、浮点数、非有限数及未知字段。最多 1024 条事件、三层容器、2 万个结构性括号和逗号。程序不修改输入，shell 重定向仍可能截断已有文件。

## 复验与安装

```sh
python3 -BS -m unittest discover -s tests -v
python3 -IB tools/matrix.py
```

矩阵通过真实 CLI 独立枚举三次目标声明、来源、到期、撤回、重试及记录完整性，共 256 种合成组合。预期 2 次符合、2 次证据不足、252 次违规。该比例只描述这组人为构造的边界案例。

在已具备 pip、setuptools 77.0.3+、wheel 的干净源码目录离线构建。

```sh
python3 -m pip wheel --no-index --no-deps --no-build-isolation -w dist .
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps dist/agent_action_audit-0.1.0-py3-none-any.whl
.venv/bin/agent-action-audit examples/policy.json examples/authorized.json
.venv/bin/python -IB tests/test_cli.py --installed
.venv/bin/python -IB tools/matrix.py --installed
```

wheel 只安装命令及程序包。示例与复验脚本请保留源包。参见 [MIT 许可](LICENSE)。
