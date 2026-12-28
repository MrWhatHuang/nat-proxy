// Command natproxy is a single binary that contains all three roles:
//
//	natproxy server    relay + key management + admin page (run on AWS)
//	natproxy client    intranet agent (run next to the service you want to expose)
//	natproxy receiver  local side: turn remote services into local ports
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"natproxy/internal/client"
	"natproxy/internal/receiver"
	"natproxy/internal/server"
	"natproxy/internal/wire"
)

const usageText = `natproxy — 自建内网穿透 (HTTP / TCP)

用法:
  natproxy server    [flags]   服务端：生成 key、中转 http/tcp、管理页面（在 AWS 服务器上运行）
  natproxy client    [flags]   客户端：填入 key，把本机内网服务代理出去（在内网主机上运行）
  natproxy receiver  [flags]   接收端：查看服务、把服务映射成本地端口（在自己电脑上运行）
  natproxy version

示例:
  natproxy server   --listen :7000 --data-dir /var/lib/natproxy
  natproxy client   --server 1.2.3.4:7000 --key npk_xxxxxxxx
  natproxy receiver --server 1.2.3.4:7000 --token npr_xxxxxxxx --ui 127.0.0.1:8686

每个子命令加 --help 查看全部参数。
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usageText)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = runServer(os.Args[2:])
	case "client":
		err = runClient(os.Args[2:])
	case "receiver":
		err = runReceiver(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("natproxy %s\n", wire.Version)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func addTLSFlags(fs *flag.FlagSet) (enabled, skip *bool, ca *string, name *string) {
	enabled = fs.Bool("tls", true, "连接服务端时使用 TLS（默认开启；仅本机明文调试才用 --tls=false）")
	skip = fs.Bool("tls-skip-verify", false, "跳过 TLS 证书校验（仅临时测试用，生产请用 --tls-ca）")
	ca = fs.String("tls-ca", "", "信任的 CA 证书文件（PEM；服务端自签证书可用 <data-dir>/tls-selfsigned.crt）")
	name = fs.String("tls-server-name", "", "TLS SNI / 证书上的主机名（默认取 server 地址的主机部分）")
	return
}

func dialOptions(tlsOn, skip bool, ca, name string) wire.DialOptions {
	return wire.DialOptions{
		Timeout:       10 * time.Second,
		TLS:           tlsOn,
		TLSSkipVerify: skip,
		TLSCAFile:     ca,
		TLSServerName: name,
	}
}

// --- server ---------------------------------------------------------------

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	listen := fs.String("listen", ":7000", "控制口监听地址：客户端 / 接收端的数据与控制连接")
	adminListen := fs.String("admin-listen", "127.0.0.1:9000", "管理页面 (HTTP) 监听地址（默认只绑 loopback）")
	adminToken := fs.String("admin-token", os.Getenv("NP_ADMIN_TOKEN"), "管理口令；留空则自动生成并保存到 <data-dir>/admin-token")
	receiverToken := fs.String("receiver-token", os.Getenv("NP_RECEIVER_TOKEN"), "接收端口令（只读）；留空则自动生成并保存到 <data-dir>/receiver-token")
	dataDir := fs.String("data-dir", "./data", "数据目录：keys.json、admin-token、receiver-token、自签证书")
	tlsCert := fs.String("tls-cert", "", "控制口 TLS 证书文件（PEM），与 --tls-key 同时提供；不给则自动生成自签证书")
	tlsKey := fs.String("tls-key", "", "控制口 TLS 私钥文件（PEM）")
	insecurePlaintext := fs.Bool("insecure-plaintext", false, "关闭控制口 TLS（仅本机开发调试；生产勿用）")
	adminCert := fs.String("admin-tls-cert", "", "管理页面 TLS 证书文件（可选）")
	adminKey := fs.String("admin-tls-key", "", "管理页面 TLS 私钥文件（可选）")
	_ = fs.Parse(args)

	s, err := server.New(server.Config{
		Listen: *listen, AdminListen: *adminListen, AdminToken: *adminToken,
		ReceiverToken: *receiverToken, DataDir: *dataDir,
		TLSCert: *tlsCert, TLSKey: *tlsKey, InsecurePlaintext: *insecurePlaintext,
		AdminTLSCert: *adminCert, AdminTLSKey: *adminKey,
	})
	if err != nil {
		return err
	}
	ctx, cancel := signalContext()
	defer cancel()
	return s.Run(ctx)
}

// --- client ---------------------------------------------------------------

func runClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	serverAddr := fs.String("server", os.Getenv("NP_SERVER"), "服务端控制口，例如 1.2.3.4:7000；也支持 https://域名/tunnel（HTTPS WebSocket 反代）")
	key := fs.String("key", os.Getenv("NP_KEY"), "管理页面生成的 key（npk_ 开头）")
	tlsOn, skip, ca, name := addTLSFlags(fs)
	_ = fs.Parse(args)

	if *serverAddr == "" || *key == "" {
		return fmt.Errorf("必须提供 --server 和 --key\n\n  natproxy client --server 1.2.3.4:7000 --key npk_xxxx")
	}
	c := client.New(client.Config{Server: *serverAddr, Key: *key, Dial: dialOptions(*tlsOn, *skip, *ca, *name)})
	ctx, cancel := signalContext()
	defer cancel()
	return c.Run(ctx)
}

// --- receiver -------------------------------------------------------------

type mapFlags []string

func (m *mapFlags) String() string { return strings.Join(*m, ",") }
func (m *mapFlags) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runReceiver(args []string) error {
	fs := flag.NewFlagSet("receiver", flag.ExitOnError)
	serverAddr := fs.String("server", os.Getenv("NP_SERVER"), "服务端控制口，例如 1.2.3.4:7000；也支持 https://域名/tunnel（HTTPS WebSocket 反代）")
	token := fs.String("token", os.Getenv("NP_TOKEN"), "接收端口令（服务端 <data-dir>/receiver-token；不是 admin token）")
	uiListen := fs.String("ui", "127.0.0.1:8686", "本地控制台监听地址；留空关闭")
	listOnly := fs.Bool("list", false, "只列出服务端上的服务然后退出")
	tlsOn, skip, ca, name := addTLSFlags(fs)
	var maps mapFlags
	fs.Var(&maps, "map", "启动即映射: --map 服务名=127.0.0.1:端口（可重复；端口写 0 自动分配）")
	_ = fs.Parse(args)

	if *serverAddr == "" || *token == "" {
		return fmt.Errorf("必须提供 --server 和 --token\n\n  natproxy receiver --server 1.2.3.4:7000 --token npr_xxxx")
	}
	cfg := receiver.Config{
		Server: *serverAddr, Token: *token, UIListen: *uiListen,
		Dial: dialOptions(*tlsOn, *skip, *ca, *name), InitialMaps: maps,
	}
	if *listOnly {
		cfg.UIListen = ""
	}
	rx := receiver.New(cfg)
	ctx, cancel := signalContext()
	defer cancel()

	if *listOnly {
		go func() { _ = rx.Run(ctx) }()
		wc, wcancel := context.WithTimeout(ctx, 10*time.Second)
		defer wcancel()
		if err := rx.WaitConnected(wc); err != nil {
			return fmt.Errorf("连接服务端失败: %w", err)
		}
		services, err := rx.Services(wc)
		if err != nil {
			return err
		}
		printServices(services)
		cancel()
		return nil
	}

	if *uiListen != "" {
		fmt.Printf("接收端控制台: http://%s\n", displayListen(*uiListen))
	}
	return rx.Run(ctx)
}

func displayListen(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

func printServices(services []wire.ServiceInfo) {
	if len(services) == 0 {
		fmt.Println("（没有可用服务）")
		return
	}
	fmt.Printf("%-24s %-16s %-6s %-6s %s\n", "服务名", "所属密钥", "协议", "在线", "内网目标")
	for _, s := range services {
		online := "离线"
		if s.Online {
			online = "在线"
		}
		fmt.Printf("%-24s %-16s %-6s %-6s %s\n", s.Name, s.KeyName, s.Protocol, online, s.Target)
	}
}
