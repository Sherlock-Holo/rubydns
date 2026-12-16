# 仓库布局

`rubydns` 是一个基于 `compio`（thread-per-core 事件循环）与 `hickory-proto` 的 Rust DNS 代理/服务器，主要模块如下：

| 路径 | 职责 |
| :--- | :--- |
| `src/main.rs` | 进程入口（配置 `MiMalloc` 并启动 `rubydns::run`） |
| `src/lib.rs` | CLI 参数解析、worker 线程调度、server/backend 装配与优雅退出 |
| `src/config.rs` | YAML 配置反序列化与默认值定义 |
| `src/addr.rs` | 监听地址与 TLS 证书/私钥的运行时表示（`BindAddr`） |
| `src/log.rs` | `tracing` 日志初始化（TTY Pretty / 非 TTY 单行 Compact）、OTel 接入与 DNS 摘要格式化 |
| `src/proxy.rs` | `ProxyBackend` 请求入口：缓存查询/回填、域名路由分发与重试 |
| `src/cache.rs` | 跨 worker 共享的 DNS 响应缓存（支持正缓存、RFC 2308 负缓存与 ECS 子网前缀模糊） |
| `src/route/` | 域名路由表（`mod.rs` normal 列表、`dnsmasq.rs` dnsmasq 规则导入） |
| `src/filter/` | 请求过滤器（`ecs.rs` 动态 ECS、`static_ecs.rs` 静态 ECS） |
| `src/layer.rs` | 过滤器与后端组装器（`LayerBuilder`） |
| `src/backend/` | 上游后端实现（`udp.rs`、`tls.rs`、`https.rs`、`quic.rs`、`static_file.rs`、`group.rs`） |
| `src/server/` | 服务端监听实现（`udp.rs`、`tls.rs`、`quic.rs`、`http.rs` 含 H2/H3） |
| `src/utils.rs` | `retry`、`TimeoutExt`、`PartsExt`、`BytesMutPool` 等基础工具 |
| `src/wrr.rs` | 平滑加权轮询（Smooth Weighted Round-Robin）实现 |
| `examples/` | 示例配置、路由规则列表与本地测试证书 |

# 代码检查

如果遇到了你不认识的 rust 语法，不要乱改，需要看 rust-analyzer 是否有报错

- 如果 rust-analyzer 没有报错，那么就是没问题的
- 如果 rust-analyzer 报错但是 cargo clippy 没报错，那么就是没问题的

# 代码质量约束

代码必须使用 Rust Edition 2024 风格来编写。

代码标准必须达到"明显没有问题"：结构清楚、边界清楚、错误路径可读、类型表达意图，避免依靠隐含约定或偶然可用的状态。实现时优先让数据模型、trait 和消息类型表达不变量，少用散落的字符串和临时状态。

不得滥用 `#[must_use]`。

不允许新增任何 `#[allow(dead_code)]`。

不得新增任何本项目代码引起的 `cargo clippy` warn，除非是依赖本身导致的（检查命令：`cargo clippy --all-targets -- -D warnings`）。

不得重复 `use` 已经在 prelude 里面的内容。

## 依赖版本

`Cargo.toml` 中本次新增或修改的依赖版本必须写完整的 `x.y.z`（或显式 `git` / `path` 依赖），不得只写 `x.y`。例如使用 `serde_yaml = "0.9.34"`，不要写 `serde_yaml = "0.9"`；存量未改动的依赖不强制顺手清理。

## 空行

先跑 `cargo fmt`，再按下面习惯补空行（rustfmt 不管这些）。

用空行标出语义边界，一步一事：

- 连续的校验 / `let` / 构造之间：做完一步空一行，再写下一步
- `match` 各实质分支之间空一行（短分支也一样）
- 结构体字段按语义分组，组与组之间空一行；字段上的 `///` 紧贴该字段
- 一组相关的 `spawn` / 任务绑定之间空一行
- 解释性 `//` 紧贴它所说明的下一句；与上一段逻辑之间先空一行
- 先算出中间值，空一行，再 `Ok(...)` / `return`，避免把很长的闭包直接塞进 `Ok(...)`

```rust
// 不好：整段挤在一起，或 Ok(很长的闭包)
// 好：
let response = backend.dyn_send_request(message, src).await?;

Ok(response)
```

## 导入路径

优先直接 `use` 类型本身，使用时写短名，不要写 `crate::xxx::yyy::Z` 这类完整路径。

- 类型在当前文件**不会冲突**：直接导入并使用短名，例如 `use crate::log::MessageSummary` 后写 `MessageSummary`。
- 类型在当前文件**会冲突**：用 `as` 起别名绕开，例如 `use crate::config::Backend as BackendConfig`。
- 如果使用的不是类型而是**普通函数**，可以仅导入倒数第二内层，例如 `std::path::absolute` 可以导入 `std::path` 然后使用 `path::absolute`。
- 如果使用的是 macro，跟普通函数同样处理，例如 `futures_util::select!` 可以直接使用，不导入 `select` macro；也可按现有风格统一导入（如 `use futures_util::select;` 后写 `select!`），不要在函数体内写 `crate::...::macro!`。
- 没有直观别名可选时：保留一层 parent，例如 `config::Backend`；仍不要写 `crate::...` 完整路径。

## tracing 日志宏

日志宏统一通过 `use tracing::{debug, error, info, trace, warn};` 导入后短名调用（`info!(...)`、`debug!(...)` 等），不要写成 `tracing::info!(...)` 完整路径。

## 类型推断

1. 优先使用类型推导，在可以推导出类型时，**绝对**不写类型标记。
2. 如果需要写类型标记，只写必须部分，例如可以写 `collect::<HashMap<_, _>>()` 而**不是** `collect::<HashMap<String, String>>()`。在使用 `_` 不够使用时，只标记必须的，可以推导的则不写，例如如果 map value 不能推断，key 类型可以，则写 `collect::<HashMap<_, String>>()`。
3. 优先在函数/方法调用方里写必要的类型标记，例如可以写 `let n = "1".parse::<i32>()` 而**不是** `let n: i32 = "1".parse()`。

## Clone 写法

对已实现 `Clone` 的类型，直接调用 `.clone()`，不要写 `Arc::clone(&value)`、`Rc::clone(&value)` 等 `Type::clone(&x)` 形式。

## pin macro

不得使用 `tokio::pin` 和 `futures_util::pin_mut`，必须使用标准库的 `pin!` macro（通过 `use std::pin::pin;` 直接使用 `pin!(...)`，不要写 `pin::pin!`）。

## join macro

不得使用 `tokio::join`，必须使用 `futures_util::join`（或 `futures_util::future::join`）。

## select macro

不得使用 `tokio::select`，必须使用 `futures_util::select`。

## 测试取舍

只测试重点路径和功能：边界条件、错误路径、状态机/并发、与外部系统的契约。不为显而易见正确的代码写测试（derive 宏展开、简单转发、库本身的行为——例如不要给 clap derive 的结构体写解析测试）。一个功能的测试不超过 10 个，抓重点。

## 测试模块导入

`#[cfg(test)] mod tests` 必须放在源文件末尾，位于所有生产代码（类型定义、`impl`、常量等）之后。

`#[cfg(test)] mod tests` 中优先写 `use super::*`，复用父模块本地定义的符号（类型、函数、`pub(crate)` 项等）。父模块的 `use crate::...` 不会被子模块继承；tests 里缺少什么，就在 `mod tests` 内直接补 `use crate::...` 或 `use std::...`。不要为测试在父模块写 `pub(crate) use` 或 `#[cfg(test)] pub(crate) use`。

## 函数归属

逻辑应优先写成主要操作对象的 method（有 `self`）或 associated function（无 `self`），不要写成模块级裸函数，也不要挂在无关类型上；外部 crate 类型无法直接 `impl` 时，先用本地 newtype 包装。serde 的 `deserialize_with` / `serialize_with` / `skip_serializing_if` 回调除外。

## 类型选择

能用 enum 表达有限集合的地方，不用 `String` 或 `int` 裸写法。外部规范中的固定标签集合应映射为 enum。

## 异步 trait（AFIT）

定义异步 trait 时，trait 侧使用返回 `impl Future` 的同步方法签名；具体类型实现时直接写 `async fn`。注意 `rubydns` 基于 `compio` thread-per-core 模型，线程内异步 trait 不必强加 `+ Send`（需要跨线程调度时再加 `+ Send`）：

```rust
pub trait Example {
    fn load(&self, id: &Id) -> impl Future<Output = Result<Item, Error>>;
}

impl Example for FileExample {
    async fn load(&self, id: &Id) -> Result<Item, Error> {
        // ...
    }
}
```

不要在实现里再包一层 `fn load(...) -> impl Future { self.load_inner(...) }` 转发。需要复用的逻辑应提取为私有 `async fn` 辅助方法，由 trait 实现直接调用。

需要对象安全（`dyn DynTrait`）的异步分发接口，按项目既有约定定义返回 `LocalBoxFuture` 的 `Dyn*` 适配 trait（见 `src/backend/mod.rs`）。

# 代码提交

除非用户主动要求，否则**永远**不允许使用 `git commit` 提交代码（也不擅自 `push`、切分支或修改未要求变动的依赖版本）。
