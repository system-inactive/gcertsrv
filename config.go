package main

import (
	"os"
	"strings"
)

type Config struct {
	Keys map[string]string
}

func NewConfig() *Config {
	c := &Config{
		Keys: map[string]string{
			"privatekey_file":            "privkey1.pem",
			"csr_file":                   "req.csr",
			"privatekey_size":            "2048",
			"delete_csr_file":            "true",
			"print_privatekey":           "false",
			"stdout_certificate_request": "false",
			"country":                    "Country",
			"province":                   "PR",
			"city":                       "City",
			"organization":               "Org",
			"organizationalunit":         "OU",
			"timeout":                    "6000",
		},
	}
	envKeys := c.getEnv("CRTSRV_")
	for k, v := range envKeys {
		c.Keys[k] = v
	}
	return c
}

// Get all envs with prefix p, and return map
func (c *Config) getEnv(p string) map[string]string {
	e := os.Environ()
	envs := make(map[string]string)
	for _, i := range e {
		if strings.HasPrefix(i, p) {
			s := strings.SplitN(i, "=", 2)
			ss, b := strings.CutPrefix(s[0], p)
			if !b {
				continue
			}
			envs[strings.ToLower(ss)] = s[1]
		}
	}
	return envs
}
