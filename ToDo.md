# To Do Lists

## 1. Crypto Primitives

- [x] Digital Signature

	> sign/sign_tools.go

	```Go
	// 获取ED25519公钥和私钥
	func GenED25519Keys() (ed25519.PrivateKey, ed25519.PublicKey)

	// 用私钥进行签名
	func SignEd25519(priKey ed25519.PrivateKey, data []byte) []byte

	// 验证签名
	func VerifySignEd25519(publicKey ed25519.PublicKey, data []byte, sig []byte) (bool, error)
	```


- [x] Aggregate Signature
	
	> sign/sign_tools.go

	```Go
	// 获取BLS公钥（Point）和私钥（Scalar）
	func GenBLSKeys() (kyber.Scalar, kyber.Point)

	// 用私钥进行签名
	func SignBLS(x kyber.Scalar, data []byte) ([]byte, error)

	// 验证单个签名
	func VerifyBLS(X kyber.Point, data []byte, sig []byte)

	// 对多个签名进行聚合
	func AggregateBLSSignatures(sigs ...[]byte) ([]byte, error)

	// 对多个公钥进行聚合
	func AggregateBLSPublicKeys(keys ...kyber.Point) kyber.Point

	// 验证聚合签名
	func VerifyBLSAggregate(aggPub kyber.Point, data []byte, aggSig []byte) (bool, error) 
	```
	
- [x] Threshold Signature
	
	> sign/sign_tools.go

	```Go
	// 获取阈值密钥（t-of-n）
	// 返回 n 份私钥份额（每个节点一份）与公共多项式（所有节点共享）
	func GenTSKeys(t, n int) ([]*share.PriShare, *share.PubPoly)

	// 使用私钥份额进行签名
	func SignTSPartial(priKey *share.PriShare, data []byte) []byte

	// 将收集到的部分签名恢复为完整阈值签名
	func AssembleIntactTSPartial(partialSigs [][]byte, pubPoly *share.PubPoly, data []byte, t, n int) []byte

	// 验证完整阈值签名
	func VerifyTS(pubPoly *share.PubPoly, data []byte, intactSig []byte) (bool, error)
	```
	
- [ ] Common Coin
	
	> broadcast_primitive/aba/commoncoin.go
	
	基于已实现的 Threshold Signature 实现CC,可参考 [Alea-BFT的CC实现](https://github.com/MatheusFranco99/ssv/tree/main/protocol/v2_alea/alea/instance)



## 2. Network Layer               

> Network Layer 充当底层 TCP 与 Node 之间的桥梁。处理连接的建立，消息的缓存和编解码等。

- [x] dialConn

	> conn/net_transport.go
	
	发送新的连接请求

	```Go
	// 发起连接
	func (n *NetworkTransport) dialConn(target string) (*NetConn, error) 
	```
	
- [x] handleConn
	
	> conn/net_transport.go
	
	处理新的连接请求

	```Go
	// 监听新的连接
	func (n *NetworkTransport) listen() 

	// 处理连接请求
	func (n *NetworkTransport) handleConn(connCtx context.Context, conn net.Conn) 
	```
	
- [x] sendMsg
	
	> conn/net_transport.go
	
	发送消息

	```Go
	// 编码并发送消息
	func SendMsg(conn *NetConn, rpcType uint8, args interface{}, sig []byte) error
	```
	
- [x] handleMsg
	
	> conn/net_transport.go
	
	处理消息
	
	```Go
	// 解码并处理消息
	func (n *NetworkTransport) handleMsg(r *bufio.Reader, dec *codec.Decoder) error 
	```




## 3. Broadcast Primitives

- [x] Consistent Broadcast
	
	> broadcast_primitive/cbc/cbc.go

- [x] Reliable Broadcast
	
	> broadcast_primitive/rbc/rbc.go

- [ ] Asynchronous Binary Agreement
	
	> broadcast_primitive/rbc/aba.go
	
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
