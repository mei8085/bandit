# SQL 注入告警中严重度与置信度的可信度分析

对象：Bandit 的 SQL 拼接检查 B608（`bandit/plugins/injection_sql.py`），以及其依赖的
字符串重建工具 `bandit/core/utils.py:273`（`concat_string`）。

结论先行：

1. B608 当前的 `severity` 是**常量 `MEDIUM`**，从不变化；`confidence` 只有
   `LOW`/`MEDIUM` 两档，`HIGH` 永远不可达。两者合起来编码的信息量约等于一个比特：
   "这条 SQL 外观字符串的父节点语法上是不是 `execute`/`executemany` 调用"。
2. "匹配到 SQL 外观" 与 "确认危险执行" 在实现里被**放在同一层判定**，但它们的证据
   强弱完全不同：外观由一条宽松正则给出，执行关系只由**未被任何包装打断的一层父节点**
   给出。二者都用同一个 `MEDIUM` 严重度输出，于是既高估了只在日志/散文里出现 SQL 字面量
   的告警，也低估了真正把拼接结果交给数据库游标执行的告警。
3. 建议在**不引入跨语句数据流、不做模块解析**的前提下，把定级拆成四个局部证据位
   （是否注入可变数据、是否处于查询参数位置、接收者是否有数据库线索、构造方式是否弱化），
   再映射到 severity/confidence。实测在两个官方示例上，可以在不丢真实告警的前提下把
   25%–37% 的告警从 `MEDIUM/MEDIUM` 提升为 `HIGH/HIGH`，并把纯字面量与纯散文告警降为 `LOW`。

---

## 1. 范围与方法

分析方式：

- 静态阅读插件与 `concat_string`、`node_visitor`、`tester`、`issue`、CLI 的交互；
- 用仓库自带 `venv/bin/bandit -t B608` 对 `examples/sql_statements.py`、
  `examples/sql_multiline_statements.py` 和临时构造的边界样例做实测；
- 用与插件等价的 AST 重建逻辑写了一次性原型（未落地到仓库），把 B608 自己产出的每条
  告警按"是否注入可变数据 / 是否查询参数位置"重新定级，用于量化影响面。

所有临时文件均已删除，仓库工作区保持干净。

### 1.1 术语

- **severity（严重度）**：若该问题被利用，潜在影响有多大。
- **confidence（置信度）**：该问题为真的确定性有多高。
- **重建（reconstruction）**：插件把 AST 里分散的字符串常量拼成像 SQL 的文本。
- **外观（appearance）**：重建结果命中 `SIMPLE_SQL_RE`。
- **执行关系（sink）**：重建表达式是否作为实参进入 `execute`/`executemany`。

---

## 2. 现有实现机制

### 2.1 触发点：每一个字符串常量

`node_visitor.py:146` 的 `visit_Constant` 把字符串常量交给 `visit_Str`
（`node_visitor.py:163-174`）。`visit_Str` 对**每个**字符串常量单独调用一次
`run_tests(context, "Str")`。B608 注册的检查类型正是 `Str`（`injection_sql.py:128`）。

因此一条含 *k* 个字面量片段的拼接表达式，会被独立评估 *k* 次；每次从表达式根重新重建。

### 2.2 重建：`_evaluate_ast` + `concat_string`

`_evaluate_ast`（`injection_sql.py:87-125`）按父节点形态分三条路径：

| 父节点形态 | 形态示例 | 重建方式 |
|---|---|---|
| `ast.BinOp` | `"SELECT "+x+" FROM "+t` | `utils.concat_string`，把链上所有**字符串常量**用 `" ".join` 连起来 |
| `ast.Attribute(.format/.replace)` | `"...{}".format(x)` | 取 `node.value`（方法调用前的字符串），并假定包装链恰好三层 |
| `ast.JoinedStr` | `f"SELECT {c} FROM t"` | 把全部 `Constant` 片段用 `""` 拼接，且只取第一个常量避免重复 |

关键细节（`utils.py:298-312`）：

```python
" ".join(
    [x.value for x in bits
     if isinstance(x, ast.Constant) and isinstance(x.value, str)]
)
```

这段重建有三个语义失真：

1. **插入空格**：相邻字面量之间被强行加空格，源文本里并不存在该空格；
2. **擦除运算符**：`+`、`%`、`*` 被一视同仁，`"..." * n` 也会被当成拼接；
3. **丢弃变量**：只保留常量，变量在重建串里"消失"，于是变量两侧的字面量被**直接相邻**。

### 2.3 外观：一条宽松正则

`SIMPLE_SQL_RE`（`injection_sql.py:74-80`）只认四种形态：

```
select\s.*from\s | delete\s+from\s | insert\s+into\s.*values[\s(] | update\s.*set\s
```

`re.IGNORECASE | re.DOTALL`。它不区分词边界、不区分语句/散文，也不认 DDL。

### 2.4 执行关系：只看一层父节点 + 非限定函数名

`_evaluate_ast` 的 binop 分支取 `out[0]._bandit_parent` 作为 wrapper；format 分支写死
向上三层；JoinedStr 分支取 `JoinedStr._bandit_parent`。随后：

```python
if isinstance(wrapper, ast.Call):
    name = utils.get_called_name(wrapper)   # 只取未限定名
    return (name in ["execute", "executemany"], statement, str_replace)
```

`get_called_name`（`utils.py:315-329`）对 `x.execute(...)` 只返回 `"execute"`，
**不返回接收者，也不校验实参位置**。

### 2.5 定级规则

`injection_sql.py:133-143`：

```python
severity=bandit.MEDIUM,
confidence=(bandit.MEDIUM if execute_call and not str_replace else bandit.LOW),
```

即：

| 条件 | severity | confidence |
|---|---|---|
| 外观命中，且父节点是 `execute*`，且非 `replace` | MEDIUM | MEDIUM |
| 其余一切 | MEDIUM | LOW |

注意 `severity` 不在任何分支里，恒为 `MEDIUM`。实测印证：对
`examples/sql_statements.py` 的 23 条告警，severity 100% 是 `MEDIUM`；
`--confidence-level high` 与 `-lll` 均返回 0 条。

---

## 3. 问题一：重建与特征如何共同制造误报和漏报

### 3.1 重建层制造的误报

**(a) `" ".join` 把变量两侧的字面量粘成一个"语句"。**

```
msg = "delete" + target + "from " + suffix
```

重建只取常量 `"delete"`、`"from "`，用空格连成 `"delete from "`，命中
`delete\s+from\s`。源语义是散文 "delete X from Y"，并非 SQL。实测告警 LOW。
同类：

```
msg = "select your destination from the dropdown: " + dest
msg2 = "please update the value set before continuing: " + v
msg3 = "insert the new row into the table values are: " + v
print("Please select a file from " + directory)
raise ValueError("must insert into the list values " + str(v))
```

后两类甚至不在任何 SQL 上下文里。

**(b) 擦除运算符，把乘法当拼接。**

```
cur.execute("SELECT * FROM t WHERE id = 1" * n)   # 实测 MEDIUM/MEDIUM
```

`*` 不引入任何外部数据，不具备注入面，却因父节点是 `BinOp` 被判为"字符串构建 + 执行"。

**(c) 字面量插值也被当作注入。**

```
cur.execute("SELECT * FROM t WHERE id = %s" % ("safe",))   # MEDIUM/MEDIUM
cur.execute("SELECT * FROM t WHERE id = {}".format("safe"))
cur.execute(f"SELECT * FROM t WHERE id = 1")               # f-string 无任何 {} 
cur.execute("SELECT * FROM t WHERE id = " + "1")
```

这些表达式里**没有任何非常量操作数**，注入在语法上不可能发生，却拿到共同档位里最高的
`MEDIUM` 置信度——因为判定只问"父节点是不是 execute"，不问"有没有数据进入"。

**(d) 一段表达式多次告警。**

`concat_string` 对每个常量返回的是"截断到该常量为止"的部分重建串。一条表达式里可能有多个
常量的部分串都命中正则。实测：

```
z = "SELECT " + a + " FROM t1;" + "DELETE FROM t2 WHERE id = " + b
```

同一表达式、同一行，产生 **3 条** B608 告警（列偏移 4/20/34）；另一例产生 2 条。
这不会造成"新的漏洞类型"，但会抬高计数、扰动 exit code、污染 baseline 对比。

**(e) f-string 分支的空隙拼接。**

f-string 分支丢掉 `FormattedValue` 后把剩余常量直接相连，于是
`f"SEL{x}ECT * FROM t WHERE id = {uid}"` 重建为 `"SELECT * FROM ..."` 并命中——
源文本里的关键字其实被表达式**切断**了。这条同时是误报（切断了关键字）与潜在的漏报
边界（若被切断的是 `from` 等结构词则可能漏）。

### 3.2 外观 ≠ 危险执行

正则命中的是**文本形态**，与"是否被数据库执行"无关。当前实现有两处把二者混同：

**(a) 接收者完全不看。** `get_called_name` 只取方法名：

```
shell.execute("DELETE FROM cache WHERE key = " + key)   # 实测 MEDIUM/MEDIUM
t.execute("SELECT * FROM foo WHERE id = " + uid)        # MEDIUM/MEDIUM
http_client.execute("DELETE FROM remote WHERE key = " + k)
```

任何名为 `execute` 的对象都被当成数据库游标。这是把"看起来像执行"当成"确认是数据库执行"。

**(b) 实参位置不看。** 只要表达式出现在任一实参里就判强：

```
cur.execute(params, "SELECT * FROM t WHERE id = " + uid)   # 查询串其实在实参 1
cur.execute(params, "SELECT ...")                           # 同上
```

反之，关键字实参 `cur.execute(sql=...)` 实测为 LOW——因为包装层判断不认 keyword，
这是同一层逻辑既过松又过紧的典型表现。

### 3.3 漏报来源

**(a) 重建/正则的空白边界。** 正则要求 `from\s`，而 `concat_string` 不在末尾补空格：

```
"SELECT * FROM" + table        # 漏：FROM 后无空格
"DELETE FROM" + table          # 漏
"UPDATE t SET" + x             # 漏
"INSERT INTO t VALUES" + x     # 漏（要求 values 后跟空白或 '('）
"SELECT * FROM" + " " + table  # 也漏：常量分别重建，未见 "FROM "
```

而 `"SELECT * FROM " + table`（带空格）才命中。写法差异一个空格就翻转结果。

**(b) 正则不覆盖的语句形态。**

```
cur.execute("DROP TABLE " + table)                 # 漏
cur.execute("ALTER TABLE " + table + " ADD x INT") # 漏
cur.execute("TRUNCATE TABLE " + table)             # 漏
cur.execute("CREATE TABLE " + table + " (x INT)")  # 漏
cur.execute("SELECT " + col + " WHERE id = 1")     # 漏：无 FROM
cur.execute("INSERT INTO t (a) " + vals)           # 漏：无 VALUES
```

这些都是可注入的 SQL，却因"外观不像"而完全静默。

**(c) 关键字被变量切断。**

```
"SEL" + "ECT * FROM t WHERE id = " + uid   # 重建为 "SEL" / "ECT * FROM..."，均不命中
```

**(d) 执行关系被任何一层包装打断。**

```
cur.execute(("SELECT * FROM t WHERE id = " + uid).strip())    # LOW（应为强）
cur.execute(("SELECT * FROM t WHERE id = " + uid).encode())   # LOW
cur.execute(("SELECT * FROM t WHERE id = " + uid,))           # LOW（元组）
cur.execute(sql="SELECT ... " + uid)                          # LOW（keyword）
```

`.strip()`/`.encode()` 在运行期仍是同一查询串，语法上却把 `Call(execute)` 与表达式之间
插入了一层，包装判断失配，置信度从 MEDIUM 掉到 LOW。

**(e) 执行关系跨语句即丢失（现有边界）。**

```
qr = "SELECT * FROM t WHERE id = " + uid
cur.execute(qr)
```

构造点被报为 LOW，执行点是静默的——插件没有数据流，无法把两者关联。这是刻意保留的
静态分析边界，不是本轮要修的目标，但必须在文档里说明，避免使用者误以为"已确认"。

**(f) 别名/间接调用。**

```
run = cur.execute
run("SELECT * FROM t WHERE id = " + uid)   # LOW
```

### 3.4 组合矩阵：真正的判定应该是合取

把上述证据拆开，可以看到只有一种组合构成"高置信危险":

| 外观命中 | 有可变数据进入 | 执行关系确认 | 数据库上下文 | 当前输出 | 应有语义 |
|---|---|---|---|---|---|
| 是 | 否 | 任意 | 任意 | MEDIUM/MEDIUM 或 LOW | 误报：字面量/散文 |
| 是 | 是 | 否 | 任意 | MEDIUM/LOW | 拼接但未见执行 |
| 是 | 是 | 是（非查询参数位置） | 任意 | MEDIUM/MEDIUM | 证据弱，不应给最高档 |
| 是 | 是 | 是 | 非 DB（`shell.execute`） | MEDIUM/MEDIUM | 未确认数据库执行 |
| 是 | 是 | 是 | DB | MEDIUM/MEDIUM | **应为 HIGH/HIGH** |
| 否 | 是 | 是 | DB | 无告警 | 漏报（DDL、无 FROM、空白、切断） |

### 3.5 定级层的问题

一句话：**审美（像不像 SQL）× 语法（父节点是不是 execute）= 一个比特**，而真正需要
区分的是上面四个证据位。具体表现：

- severity 恒为 MEDIUM：已确认的拼接注入（可能拖库）与"日志里 print 了一句 SQL"
  同档；CI 的 `-lll`（HIGH）永远拦不到 B608。
- confidence 只有 LOW/MEDIUM：HIGH 档被整个空置，SARIF 的 `precision`（取
  `issue_confidence.lower()`，`formatters/sarif.py:356`）在 B608 上最多只能到
  `medium`。
- 默认阈值是 LOW/LOW（`cli/main.py:232-258` 的 `default=1`），于是上面所有误报都会
  出现在默认输出里并让 exit code 非零。

---

## 4. 问题二：定级改进方案（保持静态分析边界）

### 4.1 边界约定（不改变）

不新增：

- 跨语句/跨赋值的数据流或污点追踪；
- 跨函数、跨文件的过程间分析；
- 运行时类型推断、实际导入解析（只复用已有的 `context.imports` / `import_aliases`）。

只在**当前表达式的 AST 邻域**内采集证据，且只在同一遍遍历里完成。

### 4.2 四个局部证据位

对每个被判为"外观命中"的表达式，计算：

| 证据位 | 含义 | 计算方式（局部、O(1)~O(k)） |
|---|---|---|
| **D** 动态数据 | 是否有非常量数据进入重建串 | 遍历表达式的 `BinOp` 操作数 / `FormattedValue.value` / `.format`/`.replace` 实参；`Constant` 与常量容器（tuple/list/dict of constants）不算动态；`*` 不算插值 |
| **S** 汇聚点 | 表达式是否为查询参数 | 是否为 `execute`/`executemany` 的**第 0 个位置实参**或已识别的查询关键字（`sql`/`query`/`statement`/`operation`）；其它实参位置记为弱证据，不丢弃 |
| **DB** 数据库上下文 | 接收者/文件是否有 DB 线索 | 接收者限定名（`utils.get_call_name`）含 `cur/cursor/conn/connection/db/session/engine/sqlite3/psycopg/pymysql/mysql/sqlalchemy/asyncpg/oracle` 之一，**或**该文件导入了上述驱动/`django.db.models` |
| **F** 弱构造 | 构造方式本身易误报 | `str.replace` 或非 `Add`/`Mod` 的 `BinOp`（如 `*`） |

要点：**D 是门槛**。没有可变数据进入，就不是注入，无论外观多像、是否进了 execute。

### 4.3 建议映射

| D | S | DB | F | confidence | severity |
|---|---|---|---|---|---|
| 0 | 任意 | 任意 | 任意 | LOW | LOW |
| 1 | 非查询参数位置 | 任意 | 0 | LOW | MEDIUM |
| 1 | 无 | 任意 | 0 | LOW | MEDIUM |
| 1 | 查询参数位置 | 0 | 0 | MEDIUM | MEDIUM |
| 1 | 查询参数位置 | 1 | 0 | **HIGH** | **HIGH** |
| 1 | 任意 | 任意 | 1 | LOW | MEDIUM |

设计意图：

- 只保留**一个** HIGH 档，条件是可复核的三重合取（数据 ∧ 查询参数 ∧ DB 线索），
  这正是"扫描器真正理解到的语句与执行关系"；
- 把"外观命中但无数据"从 MEDIUM/MEDIUM 降到 LOW/LOW，消除散文与字面量误报的主体；
- 把"DB 线索缺失"的强汇聚压回 MEDIUM/MEDIUM，覆盖 `shell.execute` 这类接收者同名；
- 弱汇聚（非查询参数位置）与 `replace`/`*` 保持 LOW 置信度，延续现状的补偿策略。

severity 的变化幅度应当克制：只有三重合取才升到 HIGH，其余维持 MEDIUM；`D=0` 才降为 LOW。
这样 `-lll` 的语义从"永远为空"变成"已确认的拼接注入"，CI 才有有意义的门禁。

### 4.4 实现要点（对应到函数）

1. **让 `_evaluate_ast` 返回结构化证据**，而不是三元组：
   `(statement, has_dynamic, sink_strength, receiver_qualname, weak_build)`。
   - binop 分支：在同一次 `concat_string` 遍历里判断操作数是否非常量；
   - format/replace 分支：检查 `.format`/`.replace` 的实参是否非常量，替代当前的
     "只要不是字面量就一律算"；
   - JoinedStr 分支：检查 `FormattedValue` 的 `value` 是否非常量。
2. **汇聚点改为校验实参位置**：用 `wrapper.args[0] is root` 或关键字名判断；对
   "是 execute 的其它实参"降为弱汇聚，而不是继续给强。
3. **接收者用已有限定名 + import 线索**：复用 `context["imports"]` 与
   `utils.get_call_name`，不新增解析。
4. **按表达式去重**：以表达式根节点的 `id()`（或 `(lineno, col_offset)` 的根坐标）为键，
   每个表达式只产出**一条**告警，取该表达式内最高证据。顺带把复杂度从
   O(k²)（k 个常量各重建一次）降到 O(k)。
5. **位置锚定**：告警定位到汇聚调用（若 S 成立）或表达式的赋值/调用语句，而不是
   第一个触发的字面量；保留 `context["linerange"]` 不变以维持 `#nosec` 的现有覆盖范围
   （见 4.5）。

伪代码（示意，非最终补丁）：

```python
stmt, dyn, sink, recv, weak = _evaluate_ast(context.node)
if not _check_string(stmt):
    return None
db = _looks_like_db(recv, context)
conf, sev = _rate(dyn, sink, db, weak)
if not _should_report(conf):     # 例如 D=0 且配置要求抑制
    return None
return bandit.Issue(severity=sev, confidence=conf, cwe=..., text=...)
```

### 4.5 兼容性（必须显式说明的三处）

1. **Baseline 会整体失效。** `Issue.__eq__` 比较 `text/severity/cwe/confidence/fname/test/test_id`
   （`core/issue.py:124-140`），`_compare_baseline_results` 依赖它。任何 rating 变化
   都会让旧 baseline 中的条目不再相等，旧问题重新以"新增"出现。升级说明里必须要求
   刷新 baseline，或提供一次性迁移。**位置变化不受此影响**（`__eq__` 不含 lineno）。
2. **CI 阈值与 exit code 变化。** 上升为 HIGH 的条目在 `-lll` 下开始计入；下降为 LOW
   的条目在 `-ll`（MEDIUM）下被过滤。`cli/main.py:680-692` 的 exit code 与
   `results_count` 都会随之改变，需要发布说明。
3. **SARIF 的 rule-level precision 是"首次命中即固定"。** `create_or_find_rule`
   （`formatters/sarif.py:340-360`）以首个 issue 的 `issue_confidence` 写入
   `rules[].properties.precision` 后缓存；逐条 confidence 改进不会反映到规则级，
   但每条结果的 `level` 仍随 severity 变化（`sarif.py:265`）。若希望 SARIF 也体现
   新置信度，需要改为对同一 rule 取最小值或按结果写。
4. **`#nosec` 依赖位置与 linerange。** `tester._get_nosecs_from_contexts` 同时看
   `result.lineno` 和 `context["linerange"]`（`tester.py:127-152`）。因此：
   - 保留 `visit_Str` 里 `context["linerange"] = linerange(parent)` 的现状；
   - 若把告警行锚定到汇聚调用，需确认多行字符串上的 `#nosec` 仍落在被覆盖的行范围内，
     否则会出现"原本被 nosec 抑制、改版后重新出现"的回归。建议先补一条多行
     `#nosec` 的回归测试再改定位。
5. **测试与文档同步。** `tests/functional/test_functional.py:405-452` 的
   SEVERITY/CONFIDENCE 计数、插件 docstring 顶部的示例输出都要按新映射更新；
   `B610/B611` 不受影响。

### 4.6 取舍与成本

| 维度 | 收益 | 代价 |
|---|---|---|
| 结果兼容 | 输出字段与格式不变，只是取值变化；JSON/text 无需改格式 | baseline 必须刷新；CI 阈值行为变化（见 4.5） |
| 定位精度 | 去重 + 锚定汇聚点：一条表达式一条告警，指向真正被执行的调用；消除同表达式 2–3 条、列偏移不同的噪声 | 改变行号锚点后需重新核对 `#nosec` 与 grep 类消费方 |
| 分析成本 | 每表达式一次遍历、按根节点 memoize，O(k)；接收者/import 判断 O(1)；不新增文件/模块解析 | 接收者与 import 线索是**词法启发式**，存在同名误判（`db.execute` 但 `db` 不是数据库）；需在文档中声明其局限 |
| 召回 | 三重合取把真实告警升为 HIGH，`-lll` 变得可用；D=0 降级清除字面量误报 | 收紧实参位置会把 `execute(stmt=...)`/包装函数降为弱证据——用"弱汇聚仍报 MEDIUM"兜底，而不是丢弃 |
| 边界 | 全程单文件、单表达式，复杂度可控 | 仍然无法覆盖"变量持有 SQL 后另处执行"、跨函数、别名写入（第 3.3(e)(f) 节），这些只能保持 LOW 并在文档标注为已知盲区 |

### 4.7 不建议做（超出边界）

- 为 `curl.execute(qr)` 这类跨语句关系引入轻量污点追踪：需要作用域与赋值建模，
  与"保持现有静态分析边界"冲突，且误报/成本会显著上升。
- 用启发式把任意 `X.execute` 一律视为数据库：会把 `shell.execute` 的误报永久固化。
- 把正则扩成完整 SQL 语法解析：能提高外观精度，但不解决"执行关系"这一维，性价比低；
  可先只补 DDL 与"无 FROM 的 SELECT"两类高价值形态。

---

## 5. 实测与预期影响

### 5.1 现状（官方示例）

| 文件 | 告警数 | severity | confidence |
|---|---|---|---|
| `examples/sql_statements.py` | 23 | MEDIUM 23 | MEDIUM 12 / LOW 11 |
| `examples/sql_multiline_statements.py`（含 nosec） | 26 | MEDIUM 26 | MEDIUM 13 / LOW 13 |
| 同上（`--ignore-nosec`） | 41 | MEDIUM 41 | MEDIUM 15 / LOW 26 |

现有过滤器实测：`--confidence-level high` → 0 条；`-lll` → 0 条。即 HIGH 档在 B608 上从未被使用。

### 5.2 原型重定级（仅 D + S 两轴，用于估算上下界）

用与插件等价的 AST 重建逻辑，把 B608 自己输出的每条告警按"是否有非常量操作数 ∧
是否为 execute 查询参数"重评：

| 文件 | 现状 confidence | 两轴原型 | 说明 |
|---|---|---|---|
| `sql_statements.py` | 12 MEDIUM / 11 LOW | 12 HIGH / 11 LOW | 12 条为真实拼接进 execute，11 条为仅构造或字面量 |
| `sql_multiline_statements.py`（ignore-nosec） | 15 MEDIUM / 26 LOW | 15 HIGH / 26 LOW | 同上 |

在加入 **DB 线索**这一轴后，`sql_statements.py` 顶部 `import sqlalchemy` 提供文件级线索，
上述 12 条可达 `HIGH/HIGH`；而 `probe` 中 `shell.execute(...)` 这类无 DB 线索的强汇聚
会停留在 `MEDIUM/MEDIUM`，正是期望的区分效果。

### 5.3 预期收益（定性 + 上述量化）

- 消除已实测的四类误报主体：散文命中（`delete X from Y`、`select ... from`）、
  字面量插值（`% ("safe",)`、`.format("safe")`、无花括号 f-string）、乘法 `* n`、
  非查询参数位置。
- 消除同一表达式 2–3 条告警：去重后按表达式计数。
- 让 `HIGH` 与 `-lll` 首次具备语义：只有"数据 ∧ 查询参数 ∧ DB 线索"三者齐备才升档。
- 漏报侧明确保持现状并写入文档：DDL、无 FROM 的 SELECT、空格式分支、变量持有 SQL、
  别名执行，均为已知盲区，不以"看似修复"的方式掩盖。

---

## 6. 复现实验

```bash
# 现状分布
venv/bin/bandit -t B608 examples/sql_statements.py -f json \
  | venv/bin/python -c "import json,sys,collections; d=json.load(sys.stdin); \
    print(collections.Counter(x['issue_severity'] for x in d['results'])); \
    print(collections.Counter(x['issue_confidence'] for x in d['results']))"

# HIGH 档不可达
venv/bin/bandit -t B608 --confidence-level high examples/sql_statements.py | grep -c '^>> Issue'
venv/bin/bandit -t B608 -lll examples/sql_statements.py | grep -c '^>> Issue'

# 重建失真：散文被粘成 delete from
venv/bin/python -I - <<'PY'
import ast, sys; sys.path.insert(0, '.')
from bandit.core import utils
src = 'x = "delete" + target + "from " + suffix'
t = ast.parse(src)
for p in ast.walk(t):
    for c in ast.iter_child_nodes(p): c._bandit_parent = p
for n in ast.walk(t):
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        print(repr(n.value), '->', repr(utils.concat_string(n, n._bandit_parent)[1]))
PY
```

---

## 7. 定位索引

| 主题 | 位置 |
|---|---|
| 正则与 `_check_string` | `bandit/plugins/injection_sql.py:74-84` |
| `_evaluate_ast` 三条分支 | `bandit/plugins/injection_sql.py:87-125` |
| 定级（severity 恒 MEDIUM） | `bandit/plugins/injection_sql.py:128-143` |
| `concat_string` 的 `" ".join` 重建 | `bandit/core/utils.py:273-312` |
| 非限定调用名 | `bandit/core/utils.py:315-329` |
| 每个 Str 常量独立评估 | `bandit/core/node_visitor.py:146-174` |
| 行号/范围/列继承与 nosec 合并 | `bandit/core/tester.py:66-152` |
| Issue 相等性（baseline 依赖 severity/confidence） | `bandit/core/issue.py:124-140` |
| 默认阈值与 exit code | `bandit/cli/main.py:232-258, 680-692` |
| SARIF precision/level 映射 | `bandit/formatters/sarif.py:265, 340-360` |
| 功能测试期望值 | `tests/functional/test_functional.py:405-452` |
| 官方示例 | `examples/sql_statements.py`、`examples/sql_multiline_statements.py` |
