package main

import "os"

func sourceFunc() string {
	return "abcd"
}

func main() {
	data := sourceFunc()

	f, err := os.CreateTemp("", "test")
	if err != nil {
		panic(err)
	}

	defer f.Close()
	defer os.Remove(f.Name())

	if _, err = f.Write([]byte(data)); err != nil {
		panic(err)
	}

	print(f.Name())

	var b []byte

	if _, err = f.Read(b); err != nil {
		panic(err)
	}

	print(b)
}
