package main

import (
	//"errors"
	"log"
	"os"
	"os/exec"
)


/** 
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
} 
*/


/** Runs a command showing its output, and stops the orchestrator if it fails */
func run(name string, args ...string) {
        cmd := exec.Command(name, args...)
        cmd.Stdout = os.Stdout
        cmd.Stderr = os.Stderr
        if err := cmd.Run(); err != nil {
                log.Fatalf("%s %v: %v", name, args, err)
        }
}


/** Setting up the benchmark dir and files if they are not set already */
func setup() {
	run("mkdir", "results")
	run("mkdir", "results/figs")
	run("mkdir", "bin")

	run("gcc" ,"-g","src/benchmark.c","-o","bin/benchmark","-lssl","-lcrypto","-lcjson")
	run("./bin/benchmark")
	
	run("gcc" ,"-g","src/cache.c","-o","bin/cache","-lssl","-lcrypto","-lcjson")
	run("./bin/cache")

}

func srcCodeComp() {
	run("gcc" ,"-g","src/ecdh.c","-o","bin/ecdh","-lssl","-lcrypto","-lcjson")
	run("gcc" ,"-g","src/mlkem.c","-o","bin/mlkem","-lssl","-lcrypto","-lcjson")
	run("gcc" ,"-g","src/runner.c","-o","bin/runner","-lssl","-lcrypto","-lcjson")
}
 

func finalExec() {
	run("./bin/runner")
}


func dataAnalysis() {
	run("python3", "analysis.py")
}


func main() {
	setup()
	srcCodeComp()
	finalExec()
	dataAnalysis()
}