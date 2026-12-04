# svarog-eddsa-sparkle

本库实现基于 Curve25519 的 Sparkle 门限 EdDSA。
公开接口包含分布式密钥生成 `keygen`、批量签名 `sign_batch` 和份额轮换 `reshare`。
业务层决定参与名单，并通过 `BoundedMessenger` 传递消息。签名前，库确认本地密钥库的成员编号在名单中，且名单人数达到签名门限。
签名首轮承诺按编号升序写入名单，每个编号固定占 8 字节，使用小端序。旧版 64 位程序已采用这个格式，旧版 32 位程序须更新后才能与之共同签名。
轮换时，名单人数须满足新门限，持有旧份额的人数须满足旧门限。轮换首轮通告增加了门限信息，同场参与方须同步更新。

## 使用

```toml
[dependencies]
svarog-eddsa-sparkle = "0.2.0"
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
新建密钥时，各成员从曲线标量域均匀抽取自己的随机贡献。建钥和份额轮换都会先交换加盐的系数承诺摘要，核对全员看到的摘要表，再公开系数承诺和盐。公开内容必须与先前的摘要一致，核对通过后才发送秘密份额。
各方在最终份额证明轮同时确认根公钥和链码。链码缺省时仍取根公钥编码的 SHA-512 前 32 字节。最终证明消息的结构已更新，同一场建钥或轮换的所有成员须同步更新。
参与方在看到候选公钥后仍能退出。如果业务允许因此反复重开同一建钥请求，最终被接受的公钥仍可能有偏。需要跨重试公平性的部署应记录请求和中止原因，并采用能在约定故障范围内完成的建钥协议。
其他轮次所需的广播一致性仍由业务层保障。
本库不会自动保护调用方在进入算法接口之前发送的消息。

## 接收限额

建钥、签名和份额轮换都会按本轮消息类型限制单帧大小，每位参与方每轮最多接收 124 MiB 的编码数据。库逐帧验证，整轮成功后才交付结果。发送格式沿用原有的 pickle v3。

已有的 `TrMessenger` 可用 `with_bounded_receives` 接入。注册回调时，把 `frame.max_bytes()` 和 `frame.remaining_round_bytes()` 交给传输层。传输层先检查帧长，再读取正文。同轮所有帧共享余额。每收到一帧完整的编码数据，就调用 `frame.read_from(len, reader)` 并传回错误。HTTP 客户端还须限制响应外壳和错误正文，分块响应也按实收字节计数。

使用支持 `register_recv_bytes` 的 Svarog HTTP 客户端时，可把下面的 `chan` 传给建钥、签名或份额轮换接口。

```rust
use svarog_eddsa_sparkle::with_bounded_receives;
use svarog_messenger_client::types::Message;

let chan = with_bounded_receives(client, |client, frame, sid, topic, src, dst, seq| {
    let route = Message {
        sid: sid.into(), topic: topic.into(),
        src: src as u64, dst: dst as u64, seq: seq as u64, val: None,
    };
    client.register_recv_bytes(route, frame.max_bytes(), frame.remaining_round_bytes(), move |bytes| {
        frame.read_from(bytes.len(), bytes)
    });
});
```

## 发布检查

`0.2.0` 的源码以 `main` 上的 `v0.2.0` 标签为准。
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
核对最终提交与 `v0.2.0` 标签一致后，执行 `cargo publish --locked` 上传。
发布完成后，将对应提交和标签推送到远端，确保源码可追溯。

## 许可证

本库采用 `MIT OR Apache-2.0` 双许可证，使用者可任选其一。
完整文本见 [LICENSE-MIT](LICENSE-MIT) 和 [LICENSE-APACHE](LICENSE-APACHE)。
依赖库继续遵循各自的许可证。
