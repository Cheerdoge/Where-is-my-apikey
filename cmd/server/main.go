package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"zemu/whereismyapikey/internal/challenge"
)

func main() {
	cfg := challenge.DefaultConfig()
	flag.StringVar(&cfg.Listen, "listen", cfg.Listen, "监听地址，多人访问时用 0.0.0.0:8080")
	flag.StringVar(&cfg.Secret, "secret", "", "员工令牌的 HS256 密钥，留空则每次启动随机生成")
	flag.StringVar(&cfg.VaultSecret, "vault-secret", "", "小黑校验器的 HS256 密钥，留空则随机生成；实际值会写进第 6 条审计日志")
	flag.DurationVar(&cfg.TokenTTL, "token-ttl", cfg.TokenTTL, "员工令牌有效期")
	flag.DurationVar(&cfg.ElevationTTL, "elevation-ttl", cfg.ElevationTTL, "提权密钥有效期")
	flag.StringVar(&cfg.VaultPath, "vault-path", cfg.VaultPath, "小黑的保险箱路径")
	flag.Parse()

	server := challenge.New(cfg)
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("择木而犀 · 挑战服务已启动")
	log.Printf("  监听地址   : http://%s", cfg.Listen)
	log.Printf("  剧情入口   : GET  /start")
	log.Printf("  员工登录   : POST /login")
	log.Printf("  审计日志   : GET  /logs（需要 X-Elevation）")
	log.Printf("  小黑保险箱 : GET  %s", cfg.VaultPath)
	log.Printf("  注意：本服务故意保留了 alg=none 等漏洞，仅供教学，请勿暴露到公网。")

	serveErr := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-serveErr:
		log.Fatalf("启动失败：%v", err)
	case <-ctx.Done():
		log.Printf("收到退出信号，正在关闭……")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "关闭失败：%v\n", err)
	}
}
