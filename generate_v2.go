package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags v2 bpf_v2 ../kern/hyperion_v2.c -- -I../common
