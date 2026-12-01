# Bandit 导入门控与调用识别的协同机制分析

> 命题：文件中出现模块导入，并不必然证明某条调用会执行该模块的危险操作。
> 本文分析 Bandit 如何把"导入事实"与"调用识别"叠加成安全结论，用实验量化
> 访问顺序、作用域、条件导入对误报/漏报的影响，并提出增强方案及其兼容性、
> 开销含义。分析基于本仓库源码（`bandit/core/`、`bandit/plugins/`）与
> 本地 venv 中 Bandit 的实测行为。

## 1. 机制：两条独立证据链如何合成结论

Bandit 对"危险调用"的判定不是单一检查，而是两条证据链的合取（部分规则还叠加参数级判断）：

**证据链 A：导入门控（import gating）**
`BanditNodeVisitor` 在遍历中维护两个文件级状态（`bandit/core/node_visitor.py:31-32`）：

- `self.imports: set` —— 迄今见过的导入模块名（`visit_Import` / `visit_ImportFrom`，node_visitor.py:98-144）；
- `self.import_aliases: dict` —— 别名/短名到限定名的映射（`from a import b` 即使无 `as` 也登记 `b → a.b`，node_visitor.py:135-140）。

二者经 `pre_visit` 注入每个节点的 context（node_visitor.py:191-192），插件通过
`Context.is_module_imported_exact()`（精确成员匹配，`context.py:284-290`）或
`Context.is_module_imported_like()`（**子串**匹配，`context.py:292-304`）做门控。
典型如 B506（`plugins/yaml_load.py:52-55`）：`yaml` 未被精确导入则直接返回。

**证据链 B：调用识别（call identification）**
`visit_Call`（node_visitor.py:80-96）用 `utils.get_call_name(node, import_aliases)`
（`utils.py:49-57`）把 Call 节点解析成"伪限定名"——它只反映**代码怎么写**，
不反映名字实际绑定到什么（`_get_attr_qual_name` 的 docstring 明言此点，
utils.py:22-35）。解析结果与插件/黑名单中的 qualname 列表比对，如 B602 只查
`context.call_function_name_qual in config["subprocess"]`（`plugins/injection_shell.py:197`），
**完全不做门控**；B001 黑名单则按节点类型分别处理 Call/Import/ImportFrom
（`core/blacklisting.py:34-72`）。

**结论的合成逻辑**：一条"危险调用"成立 = 名称解析命中（B）∧ 门控通过（A，仅部分规则）∧ 参数级条件（如 `shell=True`、未指定安全 Loader）。因此：

- 文件里 `import yaml` 而从不调用 → A 真 B 假，无结论（导入本身只触发 B4xx 类"导入即告警"规则）；
- 调用了 `yaml.load` 但导入未被识别（顺序、作用域、from-import 形式）→ B 真 A 假，门控规则漏报；
- 导入存在、调用名匹配，但运行时该名字已被重新绑定 → A、B 皆"语法上真"，结论仍是误报。

即：**导入是语法事实，不是运行时事实；调用识别是文本解析，不是绑定解析。**
两者叠加只是提高了"看起来像"的置信度，并未证明调用会执行该模块的代码。

## 2. 实测：顺序、作用域、条件导入的影响

以下实验均用本仓库 venv 中的 Bandit 实测（实验文件为临时构造的最小用例）。

### 2.1 访问顺序：单次前序遍历导致"先调用后导入"漏报

`imports`/`import_aliases` 是"遍历迄今"的累积状态，而非全文件事实：

```python
yaml.load(data)   # 第 1 行：调用在导入之前
import yaml       # 第 2 行
```

**实测：B506 静默漏报**；把两行调换顺序则正常告警。门控看到的是第 1 行时刻的空
导入集。注意这不仅是门控问题：别名解析同样依赖 `import_aliases`，若写成
`y.load(d)` + 后置 `import yaml as y`，连证据链 B 的 qualname 都解析不出。
（合法 Python 中模块级先使用后导入必然 NameError，但在函数体内"先调用、模块尾部
才导入"是合法且真实的模式，此时漏报的是真实风险。）

### 2.2 作用域：单一文件级命名空间，无遮蔽追踪

- **函数内导入泄漏到全模块**：`def f(): import yaml` 之后，`def g(): yaml.load(data)`
  中 B506 照样触发（实测确认）。`imports` 没有作用域栈，g() 运行时其实会 NameError。
- **局部定义遮蔽导入名不撤销别名**（node_visitor.py:126-129 有 TODO 自述）：

  ```python
  from subprocess import Popen
  def Popen(*a, **k):   # 本地遮蔽
      pass
  Popen("ls", shell=True)
  ```

  **实测：B602/B607 误报**——别名表仍把 `Popen` 指向 `subprocess.Popen`。
  同理，导入后对模块名重新赋值（`yaml = FakeYaml()`）再调用，B506 仍误报（实测确认）。

### 2.3 条件导入：一律登记为"已导入"

`try/except ImportError`、`if TYPE_CHECKING:`、`if sys.version_info ...:` 分支中的
import 全部被无差别登记（实测三者均使 B506 门控通过）。含义是双向的：

- 对门控规则：偏松——`TYPE_CHECKING` 分支里的导入运行时从不执行，但门控照样放行
  （方向是"宁报勿漏"）；
- 对 B4xx 黑名单（导入即告警）：死分支里的导入也告警，可视为误报，也可视为
  "代码库中存在该依赖"的有意提示——这正说明保守与准确不是一回事。

### 2.4 匹配语义本身的不对称

- `is_module_imported_like` 是子串匹配：`import flask_unchained` 即满足
  `is_module_imported_like("flask")`，**实测 B201（Flask debug）对非 Flask 模块误报**。
- `is_module_imported_exact` 对 from-import 失效：`from yaml import load; load(data)`
  使 `imports = {"yaml.load"}`，精确查 `"yaml"` 失败，**实测 B506 漏报**——尽管此时
  别名表已能把 `load` 解析为 `yaml.load`，门控反而挡住了证据链 B 本可命中的结论。
- 各插件门控选择不一致：B506/B614/B202 用 exact，B201/B610/B608 用 like，
  同类风险（反序列化 vs 框架配置）享受不同的判定严格度，无设计原则可循。
- 动态调用（`getattr(m, "load")()`、`foo.list[0]()`）使 `get_call_name` 返回 `""`
  （utils.py:46, 57），证据链 B 整体失效，属固有漏报面。

## 3. 增强识别依据的方案

按"收益/侵入比"排序，四项改进均保持单文件、线性复杂度的设计定位：

**E1. 作用域感知的符号表（治 2.2 误报 + 部分漏报）**
在 visitor 中维护作用域栈（进入 FunctionDef/ClassDef 压栈，`post_visit` 已有对应
弹栈钩子），每级记录本级的 imports、aliases 及**赋值/ def /del 造成的遮蔽**。
调用点解析时从最近作用域向外查。`yaml = Fake()` 这类重绑定使别名在该作用域失效，
直接消除 2.2 的两类误报；函数内导入不再污染模块级判定。

**E2. 两遍遍历或延迟门控（治 2.1 漏报）**
第一遍只收集导入与绑定事实，第二遍做调用判定；或把门控推迟到文件遍历结束后
统一裁决。消除顺序依赖。注意：这会让"先调用后导入"从静默漏报变为正常告警，
而"调用先于导入"本身在模块级是运行时错误信号——可保留为低置信度提示而非丢弃，
避免用一个极端换另一个极端。

**E3. 统一门控语义为"段边界前缀匹配"（治 2.4 不对称）**
用谓词 `imp == mod or imp.startswith(mod + ".")` 取代 exact/like 二选一：
`yaml.load` 命中 `yaml`（修 t9 漏报），`flask_unchained` 不命中 `flask`
（修 t7 误报）。插件迁移成本极低，语义却有明确定义。

**E4. 条件导入作为置信度信号，而非二元事实（治 2.3）**
登记导入时附带其控制流上下文（try 块 / TYPE_CHECKING / 版本守卫 / 无条件），
门控规则据此调整 confidence 而非开关结论。这一点最能说明"更保守 ≠ 更准确"：
把条件导入当作已导入（现状）是偏松，当作未导入是偏严，两者都只是把不确定性
从一个方向挪到另一个方向；唯有把"条件性"显式建模为置信度维度，结论才承载
了更多信息而非更少。

## 4. 对现有规则的兼容性与分析开销

**兼容性**

- `context["imports"]` / `context["import_aliases"]` 与
  `is_module_imported_exact/like` 是事实上的公开 API（内置插件与第三方扩展点
  `bandit.plugins` 均依赖）。E1–E4 必须以**新增** context 字段
  （如 `scoped_imports`、`import_conditions`）形式落地，旧字段保留旧语义，
  旧插件行为逐比特不变；内置插件可逐个迁移，迁移一个验证一个。
- E3 改变 B201/B506 等规则的触发集合，属于**行为变更**：既有项目的 baseline
  （`bandit-baseline`）会出现"消失的误报"与"新增的命中"，需要按 semver  minor
  以上版本发布并在 changelog 中明示。`nosec` 按行号抑制，行号不变故不受影响；
  但置信度调整（E4）会改变按 confidence 过滤（`-i`/`-l`）用户的可见结果集。
- B001 黑名单按节点类型（Call/Import/ImportFrom）分发（`test_set.py:88-106`），
  不经过门控，完全不受 E1–E4 影响。

**开销**

- E1：作用域栈为每次进入/退出 O(1)，解析时 O(作用域深度)（实践中 ≤ 个位数）；
  内存增加 O(每作用域名称数)，可忽略。
- E2：多一次 AST 遍历，仍是文件大小的线性项；Bandit 单文件分析本为毫秒级，
  实测开销翻倍以内，无数量级变化。
- E3：纯谓词替换，零开销。
- E4：遍历 import 节点时已在栈上，记录条件上下文是 O(1)；无新增遍历。

四者合计仍是**单文件、两遍以内、线性**的分析，不引入跨文件解析、不引入
类型推断或定点数据流——后者才会带来数量级开销并破坏 Bandit"快速、可嵌入 CI"
的定位，明确不建议作为本问题的解法。增强的收益不在"报得更多"或"报得更少"，
而在**每条结论的证据链更贴近真实绑定关系**：误报与漏报同时收敛，而非此消彼长。

## 5. 结论

Bandit 的安全结论是"语法级导入事实 × 文本级名称解析 × 参数级条件"的合取，
导入出现只是其中一环，且这一环本身受遍历顺序、单一作用域、条件分支无差别
登记、子串/精确匹配混用四重近似影响。实验表明这些近似同时制造误报
（遮蔽不追踪、like 子串、TYPE_CHECKING 导入）与漏报（先调用后导入、
from-import 下的 exact 门控）。改进方向是把导入事实升级为**带作用域、
带条件上下文、段边界匹配**的符号信息，并作为置信度输入而非二元开关——
在保持单文件线性开销和旧 API 兼容的前提下，让结论的不确定性被显式表达，
而不是被更保守的默认值吞掉。
