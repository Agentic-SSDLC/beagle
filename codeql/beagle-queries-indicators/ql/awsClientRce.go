package main

import (
	"os"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/session"
)

func newAwsSessionFromString(user_input string) (*session.Session, error) {
	options := session.Options{
		Config:            aws.Config{},
		SharedConfigState: session.SharedConfigEnable,
	}

	f, _ := os.CreateTemp("", "hive-aws-config")
	f.Write([]byte(user_input))
	f.Close()
	defer os.Remove(f.Name())
	options.SharedConfigFiles = []string{f.Name()}
	return session.NewSessionWithOptions(options)
}
