command -v go > /dev/null || { echo none; exit; }
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod GOCACHE="$W/cache" GOPATH="$W/gopath"
printf 'module m\ngo 1.20\n' > go.mod
cat > m.go <<'G'
package main

import ("fmt"; "net"; "os"; "os/exec"; "os/signal"; "sync"; "syscall"; "path/filepath")

func main() {
	c := make(chan os.Signal, 100); signal.Notify(c, syscall.SIGUSR1)
	var w sync.WaitGroup
	for i := 0; i < 100; i++ {
		w.Add(1)
		go func() {
			defer w.Done()
			for j := 0; j < 200; j++ {
				if _, e := os.Stat("/usr/bin"); e != nil { panic(e) }
				if j%50 == 0 { syscall.Kill(os.Getpid(), syscall.SIGUSR1) }
			}
		}()
	}
	w.Wait(); <-c
	for i := 0; i < 20; i++ { if e := exec.Command("true").Run(); e != nil { panic(e) } }
	o, e := exec.Command("sh", "-c", "echo of a shell").Output(); fmt.Print(string(o), e, "\n")
	d, _ := os.Getwd(); x, _ := filepath.EvalSymlinks("m.go"); fmt.Println(d, x)
	all, e := net.InterfaceAddrs(); fmt.Println(all, e)
	for i := 0; i < 50; i++ { w.Add(1); go func() { defer w.Done(); for j := 0; j < 20; j++ { if a, e := net.InterfaceAddrs(); e != nil || len(a) != len(all) { panic(e) } } }() }
	w.Wait()
	n := 0; filepath.Walk(".", func(p string, i os.FileInfo, e error) error { if filepath.Ext(p) == ".go" { n++ }; return e }); fmt.Println(n)
}
G
go build -o out m.go && ./out; go vet m.go && echo vetted
