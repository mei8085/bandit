# 扫描策略优先级：检查选择与插件参数的生效关系排查

> 结论基于本仓库源码（`bandit/` 包）静态走读，并在 `experiments/policy-lab/`
> 中用仓库自带 `venv` 实测验证（Python 3.12，Bandit 以源码方式安装，
> `bandit.__version__` 报告 `0.0.0`）。所有引用均标注 `文件:行号`，可直接定位。

## 1. 问题陈述

CI 中常见的错误保证模式：配置文件里"写了"某个检查或某组插件参数，
流水线绿灯，操作者据此认为该安全检查已经按预期执行。但 Bandit 的
**检查选择（哪些 B 编号会跑）** 与 **插件参数（跑起来的检查用什么阈值）**
是两条独立的解析链，各自有独立的回退规则，且对"写了但无效"的输入
大多**静默忽略**。一次"无发现"的扫描可能对应三种完全不同的事实：

| 类别 | 含义 | 是否检查过代码 |
|---|---|---|
| A. 检查被排除 | 该 B 编号根本不在测试集里，AST 遍历时不会被调用 | 否 |
| B. 检查执行后没有发现 | 检查在测试集里、确实运行了，只是没有命中 | 是 |
| C. 插件采用默认参数 | 检查在跑，但用的是插件内置 `gen_config()` 默认值，操作者写的参数没有生效 | 是，但参数非预期 |

现有报告格式（txt/json/sarif/…）**没有任何一种列出本次实际激活的检查集合**
（formatters 均不消费 `BanditTestSet`，见 `bandit/formatters/` 全目录），
因此三类结果在 CI 输出里看起来一样——这就是错误保证的根源。

---

## 2. 用户输入如何形成最终扫描策略（完整链路）

### 2.1 输入来源与合并顺序

一次扫描的策略由四层输入合并而成，优先级从低到高：

1. **插件内置默认值**：每个带 `@test.takes_config` 的插件在同模块提供
   `gen_config(name)`，例如 `bandit/plugins/try_except_pass.py:82`、
   `bandit/plugins/general_hardcoded_tmp.py:59`、
   `bandit/plugins/injection_shell.py:28`。
2. **YAML/TOML 配置文件**（`-c`）：由 `BanditConfig` 加载
   （`bandit/core/config.py:38-82`），TOML 取 `[tool.bandit]` 表
   （`config.py:53-57`）。其中 `tests`/`skips` 是**检查选择**，
   与插件同名的顶层段（如 `try_except_pass:`）是**插件参数**，两者互不感知。
3. **`.bandit` INI 文件**：仅在给了目标路径时自动发现，多个即报错退出
   （`bandit/cli/main.py:46-75`），也可用 `--ini` 指定。
4. **命令行参数**（`-t`/`-s`/`-x` 等）：与 INI 冲突时命令行胜出，
   由 `_log_option_source()` 逐参数裁决（`main.py:84-101`、`:458-598`）。

注意 INI/CLI 只能提供**命令行语义**的选项；插件参数**只能**来自
`-c` 的 YAML/TOML，没有任何命令行开关可以覆盖插件参数。

### 2.2 检查选择的构造（决定哪些 B 编号会跑）

入口 `main.py:618-624`：

```python
profile = _get_profile(b_conf, args.profile, args.config_file)   # main.py:111-122
profile["include"].update(args.tests.split(",") if args.tests else [])
profile["exclude"].update(args.skips.split(",") if args.skips else [])
extension_mgr.validate_profile(profile)
```

- 不用 `-p` 命名 profile 时，include = 配置文件 `tests:`，exclude = `skips:`
  （`main.py:120-121`）；CLI 的 `-t`/`-s` 是**拼接（并集）**，不是覆盖。
- `validate_profile()` 对未知 ID 只打 `WARNING` 后继续
  （`extension_loader.py:86-94`）；include 与 exclude 有交集则直接
  `ValueError` 退出码 2（`extension_loader.py:96-100`）——这是少数会被
  明确抛出的冲突。
- 真正的过滤在 `BanditTestSet._get_filter()`（`test_set.py:26-57`）：
  - include 非空 → 只保留 include 集合；**include 为空 → 默认全量**
    （所有插件 ID + 内置 B001 + 全部黑名单 ID，`test_set.py:51-56`）。
    因此 `tests: []` 与"不写 tests"等价，都是全量，不是"什么都不跑"。
  - 最终集合 = （include 或全量）**减去** exclude（`test_set.py:57`）。
  - `B001` 是黑名单族的虚拟 ID，存在兼容展开规则（`test_set.py:37-49`）：
    单独的 `-t B001` 展开为全部黑名单检查，单独的 `-s B001` 排除全部
    黑名单检查；若同时显式列了具体黑名单 ID，则 B001 仅代表自身被丢弃。
- 过滤结果在 `_load_tests()` 里按 AST 节点类型注册成分发表
  （`test_set.py:88-106`），`BanditNodeVisitor` 每访问一个节点只调用该表内
  的检查（`node_visitor.py:218-227`）。被排除的检查连注册都不会注册。
- 空集合有兜底：`main.py:670-672` 发现 `b_ts.tests` 为空时报
  `No tests would be run` 并退出 2（fail-closed）。实测 `tests: ['B999']`
  （全为未知 ID）即触发该路径。

### 2.3 插件参数的解析（决定跑起来的检查用什么阈值）

同一次 `_load_tests()` 内，对每个**已入选**的插件
（`test_set.py:91-98`）：

```python
if hasattr(plugin.plugin, "_takes_config"):
    cfg = config.get_option(plugin.plugin._takes_config)   # 查 YAML/TOML 同名段
    if cfg is None:
        genner = importlib.import_module(plugin.plugin.__module__)
        cfg = genner.gen_config(plugin.plugin._takes_config)  # 回退内置默认
    plugin.plugin._config = cfg
```

要点：

1. 配置段的键名是 `_takes_config` 的值，**不一定等于插件函数名**。
   无参装饰器 `@test.takes_config` 取函数名（`test_properties.py:45-47`），
   带参装饰器可别名共享：B602–B607、B609 共 7 个检查共享 `shell_injection`
   段（`injection_shell.py:107` 等、`injection_wildcard.py:107-110`），
   B502/B503 共享 `ssl_with_bad_version`，B704 用 `markupsafe_xss`。
2. `get_option()` 对不存在的键、值为 `null` 的段一律返回 `None`
   （`config.py:84-101`），随即**静默回退**到 `gen_config()` 默认值，
   没有任何"你的配置段未被使用"的提示。
3. 参数解析只看键名，不做 schema 校验：段名拼错、段落在但插件已被排除，
   都不会报错。
4. 黑名单内置检查 B001 的"参数"是另一条机制——其 `_config` 由过滤后的
   黑名单数据组装（`test_set.py:59-86`）；legacy 配置里的
   `blacklist_calls`/`blacklist_imports` 会在加载期转换并发出
   `overriding data plugins` 警告（`config.py:166-194`）。

### 2.4 运行期还有两道"隐形过滤"

- **`# nosec` 注释**：在 tokenize 阶段逐行解析（`manager.py:27-28,478-499`），
  在 `BanditTester` 里检查**已经产生 Issue 之后**才丢弃
  （`tester.py:55-96`）。裸 `# nosec` 计入 `nosec` 指标，
  `# nosec B605` 计入 `skipped_tests` 指标（`metrics.py:46-60`）；
  注释里写了不存在的 ID 只打 WARNING（`manager.py:464-475`）。
  这是"检查执行了但结果被抑制"，不属于 A 类排除。`--ignore-nosec` 可关闭。
- **严重度/置信度阈值**（`-l/-i`、`--severity-level` 等）：只在**输出期**
  过滤（`manager.py:105-120`），检查照常运行、metrics 照常累计。
  实测 `-lll` 后报告只剩 HIGH 的 B605，但 txt 报告的 Run metrics 仍显示
  Low:1/Medium:1/High:1——报告与指标口径不一致，容易误读。

---

## 3. "表面已配置、实际未生效"的冲突清单

以下每条均在 `experiments/policy-lab/` 复现，配置与输出留存于该目录。

### 3.1 参数段名拼写错误 → 静默回退默认值（C 类）

`typo-section.yaml` 把 `hardcoded_tmp_directory` 误写成 `hardcoded_tmp_dir`。
扫描退出码 1、无任何警告，B108 照常按默认 `['/tmp','/var/tmp','/dev/shm']`
命中（`out-typo-section.json` 含 B108）。操作者以为收窄了目录列表，实际没有。
根因：`config.py:96-99` 键不存在返回 `None`，`test_set.py:95-97` 静默回退。

### 3.2 参数段对应的插件已被检查选择排除 → 孤儿段（A + C 类叠加）

`orphan-section.yaml`：`tests: ['B101']` 同时写了
`hardcoded_tmp_directory.tmp_dirs`。诊断显示 `active checks: 1`、
`excluded checks: 74`，只有 B101 在测试集里，参数段永远不会被任何插件读取。配置文件"看起来很完整"，
但 B108 属于 A 类（根本没跑），而不是"跑了没发现"。

### 3.3 只写 `tests:` 白名单 → 其余检查全部静默消失（A 类）

`tests: ['B101']` 时 include 非空，`_get_filter()` 走 `test_set.py:51-52`
的白名单分支，除 B101 外的 75 个检查全部排除，且报告不提示少了哪些。
这是 CI 里最常见的错误保证：把 `tests` 当成"额外关注"而非"唯一允许"。

### 3.4 未知检查 ID → 仅 WARNING，策略照常生效（A 类）

`skips: ['B999','B108']`：stderr 出现
`Unknown test found in profile: B999`（`extension_loader.py:90-94`），
但 B108 的排除正常执行。CI 若只看退出码/报告不看 stderr 警告，
会把"拼写错误的 skip"误当成有效策略。若全部 ID 都未知，则因
`main.py:670-672` 的空测试集保护退出 2（fail-closed，已实测）。

### 3.5 include 与 exclude 交集 → 硬失败（唯一被显式拦截的冲突）

同一 ID 同时出现在 `tests` 与 `skips`（配置内或 CLI 拼接后形成），
`validate_profile()` 抛 `Non-exclusive include/exclude test sets`，退出 2。
实测配置内冲突（`conflicting.yaml`）与 `-c skip-b108.yaml -t B108`
这种跨层拼接冲突都在此中止。注意 CLI 与配置是**并集拼接**
（`main.py:622-623`），跨层意外撞 ID 并不少见。

### 3.6 值为 null 的参数段 → 与不写完全相同（C 类）

`b110-empty.yaml` 只写 `try_except_pass:`（YAML 解析为 `None`）。
`get_option` 返回 `None` → 回退默认 `{'check_typed_exception': False}`
（`try_except_pass.py:82-84`），行为与不写该段一致。
另注意：**整个配置文件为空文档**（0 字节或只有注释）会在
`config.py:72` 的 dict 类型检查处抛 `TypeError` 崩溃（实测退出 1），
这与"段值为 null"是两种不同现象，排查时需区分。

### 3.7 默认参数本身决定"有没有发现"（C 类伪装成 B 类）

样本中的 `except ZeroDivisionError: pass`：默认配置下 B110 **不报警**，
因为默认 `check_typed_exception: False`（`try_except_pass.py:92-98`）；
显式置 `true` 后 B110 立即出现（`out-b110-typed-on.json`）。
"无发现"在这里不是代码干净，而是默认参数主动放过了带类型的异常。
同类还有 B108 的默认 `tmp_dirs`、B505 的默认密钥长度阈值
（`weak_cryptographic_key.py:47-56`）、B502 的默认坏协议列表、
B101 的 `skips: []` 文件名过滤等。

### 3.8 输出阈值制造的"干净"假象（B 类的子类）

`-lll`/`-ii` 等只过滤输出（`manager.py:118-120`），LOW/MEDIUM 发现
从报告消失但仍计入 metrics。消费 JSON 的 CI 若只解析 `results` 而忽略
`metrics._totals`，会把被阈值隐藏的问题当作不存在。

### 3.9 `.bandit` INI 与 `-c` YAML 的能力不对称

INI 能传 `tests/skips/targets/...`（`main.py:458-598`），但**不能**提供
插件参数；把插件参数写进 INI 不会报错也不会生效。两类文件混用时常被
误以为 INI 是 YAML 的完整替代。

---

## 4. 兼容诊断方案：让操作者识别有效策略

目标：不修改 Bandit 源码、不依赖特定输出格式，把 A/B/C 三类结果
明确区分开。方案分两层：先用 Bandit 自带信号，再用一个复用其内部
API 的诊断脚本补齐缺口。

### 4.1 先利用 Bandit 已有的可观测信号（零额外代码）

1. **保留并检查 stderr**：每次扫描开头的四行 INFO
   （`main.py:125-131`，`_log_info()`）打印合并后的 profile include/exclude
   以及 CLI include/exclude；`Unknown test found in profile`、
   `Legacy blacklist data found`、`Test in comment: ... ignoring` 等
   WARNING 都只在 stderr。CI 应把 stderr 归档并对 `WARNING` 关键字设岗。
2. **`-d/--debug` 输出测试注册表**：`test_set.py:101-105` 对每个入选插件
   打 `added function <name> (<B-id>) targeting <node>`。
   `grep "added function"` 即可得到**实际激活**的检查名单——被排除的
   检查不会出现这行。这是区分 A 类与 B 类最直接的内置手段。
3. **消费 JSON 的 `metrics` 而不只是 `results`**：
   `nosec`/`skipped_tests`（`json.py:137`、`metrics.py:20-31`）揭示运行期
   抑制；`errors` 数组列出语法错误/异常导致的跳过文件（`json.py:101-103`）。
   对比 metrics 与 results 的数量差可发现 3.8 的输出阈值隐藏。
4. **退出码语义**：0 = 无达到阈值的发现；1 = 有发现；2 = 策略/用法错误
   （空测试集、profile 冲突、配置解析失败）。CI 应把 2 与 0/1 区别对待，
   且避免用 `--exit-zero` 掩盖 1。
5. **用 `bandit-config-generator --show-defaults`**
   （`cli/config_generator.py:124-139`）导出所有插件的默认参数基线，
   与自己的 YAML 做 diff，人工识别 3.1/3.6 类无效段。

### 4.2 有效策略诊断脚本（补齐"参数来源"缺口）

上述内置信号能区分 A/B，但**无法回答 C**：Bandit 从不打印每个插件最终
拿到的 `_config` 来自用户文件还是 `gen_config()`。
`experiments/policy-lab/effective_policy.py` 复用 Bandit 自身的
`BanditConfig`、`extension_loader.MANAGER`、`BanditTestSet` 重建策略，
与真实扫描走同一套合并/回退代码，输出三部分：

- 合并后的 include/exclude、激活/排除检查计数（A 类名单）；
- 每个激活的带参插件的**参数来源**：`USER CONFIG FILE` 或
  `plugin gen_config() DEFAULT`，并逐键展示默认值→覆盖值的变化（C 类）；
- 配置文件中**没有任何激活插件消费的孤儿段**警告（直接命中 3.1/3.2）；
- 配合 `--report <bandit.json>` 对全部 B 编号做三态分类：
  `EXCLUDED (never executed)` / `EXECUTED, no finding` /
  `EXECUTED, N finding(s)`（A、B 类），并附注 nosec 抑制计数。

实测输出摘要（完整输出见 `experiments/policy-lab/`）：

```
# typo-section.yaml —— 拼错的段被当场抓出
-- WARNING: config sections no active plugin consumes --
  ! hardcoded_tmp_dir: (typo, or its plugin is excluded) silently ignored
  B108  hardcoded_tmp_directory  key=hardcoded_tmp_directory  plugin gen_config() DEFAULT

# override-b108.yaml + 对应报告 —— 参数来源与三态分类
  B108  hardcoded_tmp_directory  key=hardcoded_tmp_directory  USER CONFIG FILE
        ! tmp_dirs: ['/tmp', '/var/tmp', '/dev/shm'] -> ['/var/tmp']
  B108  EXECUTED, no finding          # 检查跑了，是新参数让它不再命中
  B110  EXECUTED, no finding          # 检查跑了，默认参数放过 typed exception
  B101  EXECUTED, 1 finding(s) reported

# orphan-section.yaml —— tests 白名单 + 孤儿参数段
active checks: 1   excluded checks: 74
  ! hardcoded_tmp_directory: (typo, or its plugin is excluded) silently ignored
  B108  EXCLUDED (never executed)
```

脚本以 `python -I effective_policy.py ...` 运行（隔离当前目录，
避免扫描目标目录中的同名模块污染导入），只读配置与可选的 JSON 报告，
不执行被扫描项目的任何代码。

### 4.3 建议固化到 CI 的检查顺序

1. 策略预检作业：跑诊断脚本，对 `EXCLUDED` 名单、孤儿段警告、
   `DEFAULT` 来源的关键插件（B110/B108/B505/B502/shell_injection 等）做评审；
2. 正式扫描保留 `-d` 日志与完整 stderr，对 `WARNING|ERROR` 设非零门槛；
3. 同时归档 JSON，校验 `errors` 为空、`metrics._totals.nosec` 与
   `skipped_tests` 的变化被审计；
4. 把"激活检查数"作为制品指标（诊断脚本输出 `active checks: N`），
   数值意外下降即说明白名单/skip 发生了 A 类静默排除，应阻断合并。

---

## 5. 关键源码索引

| 机制 | 位置 |
|---|---|
| INI 自动发现与多文件报错 | `bandit/cli/main.py:46-75` |
| CLI > INI 逐参数裁决 | `bandit/cli/main.py:84-101, 458-598` |
| profile 构造与 CLI 并集拼接 | `bandit/cli/main.py:111-122, 618-624` |
| 空测试集 fail-closed | `bandit/cli/main.py:670-672` |
| YAML/TOML 加载与 legacy 转换 | `bandit/core/config.py:38-82, 136-194` |
| 配置键查找（缺失即 None） | `bandit/core/config.py:84-101` |
| 检查过滤、默认全量、B001 展开 | `bandit/core/test_set.py:26-57` |
| 黑名单内置检查装配 | `bandit/core/test_set.py:59-86` |
| 插件参数解析与默认回退 | `bandit/core/test_set.py:88-106` |
| 未知 ID 警告 / 交集硬失败 | `bandit/core/extension_loader.py:86-107` |
| 检查执行与 nosec 抑制 | `bandit/core/tester.py:43-118` |
| 严重度/置信度仅输出期过滤 | `bandit/core/manager.py:105-120` |
| nosec 注释解析 | `bandit/core/manager.py:27-28, 464-499` |
| nosec 两类计数 | `bandit/core/metrics.py:46-60` |
| `takes_config` 命名/别名规则 | `bandit/core/test_properties.py:31-50` |
| 典型默认参数（B110/B108/B602 族） | `bandit/plugins/try_except_pass.py:82-98`、`general_hardcoded_tmp.py:59-73`、`injection_shell.py:28-78` |
| JSON 报告不含激活检查清单 | `bandit/formatters/json.py:101-137` |
