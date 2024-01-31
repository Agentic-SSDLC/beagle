package main

import (
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func newAwsSessionFromString(user_input []byte) (*clientcmdapi.Config, error) {
	return clientcmd.Load(user_input)
}
