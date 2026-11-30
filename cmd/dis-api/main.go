package main

import (
	"flag"
	"github.com/han-ry19/DIS-reconstruct/internal/api"
	"github.com/han-ry19/DIS-reconstruct/internal/backend"
	"github.com/han-ry19/DIS-reconstruct/internal/domain"
	"github.com/han-ry19/DIS-reconstruct/internal/fabric"
	"github.com/han-ry19/DIS-reconstruct/internal/opa"
	"github.com/han-ry19/DIS-reconstruct/internal/resource"
	"github.com/han-ry19/DIS-reconstruct/internal/store"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	address := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	path := flag.String("state", "runtime/state.json", "Development state file")
	network := flag.String("domain", "dis-local", "Request domain")
	fabricConfig := flag.String("fabric-config", "", "Fabric gateway configuration JSON; selects Fabric backend")
	serviceDOI := flag.String("service-doi", "dis.localhost", "Public DNS identifier for O01 capability discovery")
	capabilitiesURL := flag.String("capabilities-url", "", "Public HTTPS URL for O01 behind a reverse proxy")
	resourcePolicy := flag.String("resource-policy", "", "Trusted O03 binding policy JSON for the file backend; on Fabric provision the policy at chaincode Init")
	directPolicy := flag.String("direct-policy", "", "File backend subject issuers, signing basis and reference origin JSON")
	resourceDir := flag.String("resource-dir", "", "File backend O13 content directory containing <Data_DOI>.json files")
	httpResources := flag.String("http-resources", "", "File backend O13 HTTP origin and DOI mapping JSON")
	opaPolicy := flag.String("opa-policy", "", "File backend O06 and O08 OPA rule catalog JSON")
	flag.Parse()
	var service backend.Backend
	if *fabricConfig != "" {
		if *resourcePolicy != "" || *directPolicy != "" || *resourceDir != "" || *httpResources != "" || *opaPolicy != "" {
			log.Fatal("-resource-policy, -direct-policy, -resource-dir, -http-resources and -opa-policy configure the file backend")
		}
		b, e := fabric.Open(*fabricConfig)
		if e != nil {
			log.Fatal(e)
		}
		defer b.Close()
		service = b
	} else {
		var policy *domain.ResourcePolicy
		if *resourcePolicy != "" {
			data, err := os.ReadFile(*resourcePolicy)
			if err != nil {
				log.Fatal(err)
			}
			policy, err = domain.ParseResourcePolicy(data)
			if err != nil {
				log.Fatal(err)
			}
		}
		var direct *domain.DirectPolicy
		if *directPolicy != "" {
			data, err := os.ReadFile(*directPolicy)
			if err != nil {
				log.Fatal(err)
			}
			direct, err = domain.ParseDirectPolicy(data, *serviceDOI)
			if err != nil {
				log.Fatal(err)
			}
		}
		st, e := store.Open(*path, *network)
		if e != nil {
			log.Fatal(e)
		}
		defer st.Close()
		development := backend.Development{Store: st, ResourcePolicy: policy, DirectPolicy: direct}
		if *opaPolicy != "" {
			if policy == nil || direct == nil {
				log.Fatal("-opa-policy requires -resource-policy and -direct-policy")
			}
			raw, err := os.ReadFile(*opaPolicy)
			if err != nil {
				log.Fatal(err)
			}
			engine, err := opa.New(raw)
			if err != nil {
				log.Fatal(err)
			}
			development.RuleEngine = engine
		}
		if (*resourceDir != "" || *httpResources != "") && (policy == nil || direct == nil) {
			log.Fatal("O13 content requires -resource-policy and -direct-policy")
		}
		if *resourceDir != "" {
			content, err := resource.OpenLocalFiles(*resourceDir)
			if err != nil {
				log.Fatal(err)
			}
			defer content.Close()
			development.ResourceContent = content
		}
		if *httpResources != "" {
			data, err := os.ReadFile(*httpResources)
			if err != nil {
				log.Fatal(err)
			}
			content, err := resource.NewHTTPObjects(data, development.ResourceContent)
			if err != nil {
				log.Fatal(err)
			}
			defer content.CloseIdleConnections()
			development.ResourceContent = content
		}
		service = development
	}
	handler, err := api.NewBackendWithCapabilities(service, api.CapabilitiesConfig{ServiceDOI: *serviceDOI, PublicURL: *capabilitiesURL})
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: *address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("DIS API: %s; backend=%s", *address, service.Name())
	log.Fatal(server.ListenAndServe())
}
