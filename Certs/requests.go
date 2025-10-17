package Certs

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"
)

type ReqError struct {
	message string
}

func (e *ReqError) Error() string {
	return e.message
}

func NewCustomError(msg string) error {
	return &ReqError{
		message: msg,
	}
}

type Requests struct {
	certs *Certs
	cfg   map[string]string
}

func NewRequests(c map[string]string) *Requests {
	return &Requests{
		cfg:   c,
		certs: NewCerts(c),
	}
}

func (r *Requests) GetCertificate() error {
	t, err := strconv.Atoi(r.cfg["timeout"])
	if err != nil {
		panic("Error timeout")
	}

	client := &http.Client{
		Timeout: time.Duration(t * 10e9),
	}

	formData := url.Values{
		"Mode":             {"newreq"},
		"ThumbPrint":       {""},
		"TargetStoreFlags": {"0"},
		"SaveCert":         {"yes"},
	}
	formData.Add("CertRequest", string(r.certs.CreateCsr()))

	if r.cfg["ca_template"] != "" {
		formData.Add("CertAttrib", fmt.Sprintf("CertificateTemplate:%s", r.cfg["ca_template"]))
	} else {
		panic("no template")
	}
	formData.Add("FriendlyType", "Certificate ")

	req, err := http.NewRequest("POST", fmt.Sprintf("%s/certfnsh.asp", r.cfg["url"]),
		bytes.NewBufferString(formData.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err != nil {
		return err
	}
	req.SetBasicAuth(r.cfg["username"], r.cfg["password"])
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.0.0 Safari/537.36")

	response, err := client.Do(req)
	if err != nil {
		return err
	}

	var body []byte
	body, err = io.ReadAll(response.Body)
	if err != nil {
		fmt.Printf("Got error %s", err.Error())
	}

	p := `(?m).+certnew\.cer\?ReqID=(?P<ReqID>\d+).+`
	regex := regexp.MustCompile(p)

	match := regex.FindStringSubmatch(string(body))
	if len(match) < 2 {
		return NewCustomError("Unable to find ReqID")
		//panic("Unable to find ReqID")
	}
	reqId := match[1]

	u, _ := url.Parse(fmt.Sprintf("%s/certnew.cer", r.cfg["url"]))
	q := u.Query()
	q.Set("ReqID", reqId)
	q.Set("Enc", "b64")
	u.RawQuery = q.Encode()

	req, err = http.NewRequest("GET", u.String(), nil)

	req.SetBasicAuth(r.cfg["username"], r.cfg["password"])

	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.0.0 Safari/537.36")
	if err != nil {
		fmt.Println("Got error %s", err.Error())
		return fmt.Errorf("Got error %s", err.Error())
	}

	response, err = client.Do(req)
	if err != nil {
		fmt.Println("Got error %s", err.Error())
		return fmt.Errorf("Got error %s", err.Error())
	}

	body, err = io.ReadAll(response.Body)
	if err != nil {
		fmt.Println("Got error %s", err.Error())
	}

	//fmt.Println(string(body))

	os.WriteFile(r.cfg["cn"]+".crt", body, 0600)

	defer response.Body.Close()

	return nil
}
