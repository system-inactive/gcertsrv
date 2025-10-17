package main

import (
	"fmt"
	"gcertsrv/Certs"
	"os"
)

func config() {

}

func Run() error {
	c := Certs.NewRequests(NewConfig().Keys)
	err := c.GetCertificate()
	if err != nil {
		fmt.Println(err)
		fmt.Errorf(err.Error())
		os.Exit(1)
	}
	return err
}

func main() {
	//c := Certs.NewRequests(NewConfig().Keys)
	// c.GetCertificate()
	Run()

}
