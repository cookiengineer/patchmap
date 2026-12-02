package cache

import (
	"errors"
	"testing"
)

func TestStoreReadWriteJSON(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	value := map[string]string{"hello": "world"}
	if err := store.WriteJSON(value, "nested", "value.json"); err != nil {
		t.Fatal(err)
	}
	var loaded map[string]string
	if err := store.ReadJSON([]string{"nested", "value.json"}, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded["hello"] != "world" {
		t.Fatalf("unexpected value: %#v", loaded)
	}
	if err := store.ReadJSON([]string{"missing.json"}, &loaded); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestStoreRejectsEscapes(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Path("..", "escape"); err == nil {
		t.Fatal("expected path escape to be rejected")
	}
	if _, err := store.Path("/absolute"); err == nil {
		t.Fatal("expected absolute path to be rejected")
	}
}

func TestStoreWriteFileIfMissing(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileIfMissing([]byte("first"), "file"); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileIfMissing([]byte("second"), "file"); err != nil {
		t.Fatal(err)
	}
	data, err := store.ReadFile("file")
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "first" {
		t.Fatalf("expected first write to win, got %q", data)
	}
}
