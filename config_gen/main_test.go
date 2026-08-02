package main

import (
	"reflect"
	"testing"
)

func TestResolveFaultyNodesUsesExplicitStableSet(t *testing.T) {
	got, err := resolveFaultyNodes(8, 2, []int{4, 0})
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 4}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestResolveFaultyNodesDefaultsDeterministically(t *testing.T) {
	got, err := resolveFaultyNodes(8, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestResolveFaultyNodesRejectsInvalidSet(t *testing.T) {
	if _, err := resolveFaultyNodes(8, 2, []int{0, 0}); err == nil {
		t.Fatal("expected duplicate faulty node to fail")
	}
	if _, err := resolveFaultyNodes(8, 2, []int{0}); err == nil {
		t.Fatal("expected length mismatch to fail")
	}
}
