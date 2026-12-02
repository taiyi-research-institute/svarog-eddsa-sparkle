# svarog-eddsa-sparkle

本库实现基于 Curve25519 的 Sparkle 门限 EdDSA。
公开接口包含分布式密钥生成 `keygen`、批量签名 `sign_batch` 和份额轮换 `reshare`。
份额轮换保持参与方集合与门限不变；消息传输由调用方实现 `curve_abstract::TrMessenger` 提供。

## 使用

```toml
[dependencies]
svarog-eddsa-sparkle = { git = "https://github.com/taiyi-research-institute/svarog-eddsa-sparkle.git", tag = "v0.1.3" }
```

接口从 crate 根导出，具体参数和返回值见 API 文档。
曲线、标量及 Shamir 份额操作使用 crates.io 上的 Svarog 代数库。
调用方负责参与方配置、会话编号与通信编排。

## 通信加密

每次密钥生成、签名或重分享时，各参与方通过现有 messenger 交换临时密钥。
点对点消息和广播消息均使用 AES-GCM 加密；广播会分别发送给各接收方。
消息格式与未加密版本不兼容，同一会话的所有参与方需要使用相同的加密通信版本。
每次协议运行必须使用新的会话编号，不得复用中继中仍保留消息的旧编号。

此密钥交换没有参与方身份认证，只保护消息免遭被动窃听。
业务层负责把对端身份绑定到本次会话的成员编号，否则能够主动篡改通信的中继仍可冒充参与方。
建钥时，各成员在发送加密份额前，分别向全体成员核对会话编号、门限、成员名单及完整 Feldman 系数承诺表的摘要。收到不同摘要时返回 `CommitmentViewMismatch`。
份额轮换也经过这轮建钥检查。同一次建钥或轮换的所有参与方都须使用支持 `FiX_digest` 的版本。
其他轮次所需的广播一致性仍由业务层保障。
本库不会自动保护调用方在进入算法接口之前发送的消息。

## 发布检查

`0.1.3` 的源码以 `main` 上的 `v0.1.3` 标签为准。
检查脚本依次执行格式检查、测试、Clippy、文档构建、打包与发布预演，任一步失败都会停止。
依赖使用根目录的 `Cargo.lock`，测试使用四个并行测试线程。

```bash
scripts/prepublish.sh
```

打包与预演需要访问 crates.io，默认要求待打包文件已经提交。
在提交前检查本地修改时，可以显式使用 `--allow-dirty`。
脚本始终保留 `--dry-run`，CI 在 `main` 的推送及合并请求上执行默认检查。

```bash
scripts/prepublish.sh --allow-dirty
```

## 正式发布

将发布准备修改提交到 `main`，在干净工作区重跑默认检查。
核对最终提交与 `v0.1.3` 标签一致后，执行 `cargo publish --locked` 上传。
发布完成后，将对应提交和标签推送到远端，确保源码可追溯。

## 许可证

本库采用 `MIT OR Apache-2.0` 双许可证，使用者可任选其一。
完整文本见 [LICENSE-MIT](LICENSE-MIT) 和 [LICENSE-APACHE](LICENSE-APACHE)。
依赖库继续遵循各自的许可证。
