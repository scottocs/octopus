# To Do Lists

## 1. Crypto Primitives

- [x] Aggregate Signature
	
	> crypto/crypto.go

	[kyber/sign/bls](https://pkg.go.dev/go.dedis.ch/kyber/v3@v3.0.14/sign/bls) 已实现BLS签名和BLS聚合签名
	
- [x] Threshold Signature
	
	> crypto/crypto.go

	[kyber/sign/tbls](https://pkg.go.dev/go.dedis.ch/kyber/v3@v3.0.14/sign/tbls) 已实现BLS 阈值签名，其中在set up阶段可以使用 [kyber/share](https://pkg.go.dev/go.dedis.ch/kyber/v3@v3.0.14/share) 中的DKG算法，目前暂不考虑动态DKG
	
- [ ] Common Coin
	
	> aba/commoncoin.go
	
	基于已实现的 Threshold Signature 实现CC,可参考 [Alea-BFT的CC实现](https://github.com/MatheusFranco99/ssv/tree/main/protocol/v2_alea/alea/instance)



## 2. Network Layer

> Network Layer 充当底层 TCP 与 Node 之间的桥梁。处理连接的建立，消息的缓存和编解码等。

- [ ] dialConn

	> network/network.go
	
	发送新的连接请求
	
- [ ] handleConn
	
	> network/network.go
	
	处理新的连接请求
	
- [ ] sendMsg
	
	> network/network.go
	
	发送消息
	
- [ ] handleMsg
	
	> network/network.go
	
	处理消息
	





## 3. Broadcast Primitives

- [ ] Consistent Broadcast
	
	> cbc/cbc.go
	
	可参考 [Wahoo的RBC实现](https://github.com/CGCL-codes/Wahoo/tree/main/rbc)
	
- [ ] Asynchronous Binary Agreement
	
	> aba/aba.go
	
	可参考 [Alea-BFT的ABA实现](https://github.com/MatheusFranco99/ssv/tree/main/protocol/v2_alea/alea/instance)
	
	
	

## 4. Distributed Producer-Consumer Model

- [ ] Data Structure

  - [ ] Block

    >  core/message.go

  - [ ] Ledger

	> pool/pool.go

  - [ ] h_list

- [ ] State

  - [ ] Block CBC State
  - [ ] Block ABA State

- [ ] Node (Core)

  - [ ] Send Message
  - [ ] Handle Message
  - [ ] Network
  - [ ] Run protocol loop

## 5. Dynamic Member
> 暂不考虑
