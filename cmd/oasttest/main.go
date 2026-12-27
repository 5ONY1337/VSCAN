package main

import (
	"context"
	"fmt"
	"time"

	"vscan/internal/oast"
	"vscan/internal/scan"
)

func main() {
	srv, err := oast.Start(oast.Config{ListenPort: 18989, Advertise: "127.0.0.1:18989"})
	if err != nil {
		fmt.Println("start err:", err)
		return
	}
	defer srv.Close()
	fmt.Println("payload:", srv.Payload("probe"))

	urls := []string{"http://127.0.0.1:18097/", "http://127.0.0.1:18099/"}
	m := scan.InjectOAST(context.Background(), urls, srv, 5*time.Second, func(f string, a ...interface{}) {
		fmt.Printf(f+"\n", a...)
	})
	fmt.Println("映射:", m)

	deadline := time.After(6 * time.Second)
	n := 0
loop:
	for {
		select {
		case h := <-srv.Hits():
			n++
			fmt.Printf("回连: %s token=%s 来源=%s ｜ %s ｜ 归属=%s\n", h.Proto, h.Token, h.Remote, h.Detail, m[h.Token])
		case <-deadline:
			break loop
		}
	}
	fmt.Println("命中条数:", n)
}
