package main

func dump1(r *http.Request) {
	dump, _ := httputil.DumpRequest(r, true)
	logger2.Write(dump)
}

func dump2(r *http.Request) {
	dump, _ := httputil.DumpRequest(r, true)
	sink.Write(dump)
}
