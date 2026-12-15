package ignored
import "crypto/tls"
var _ = tls.Config{InsecureSkipVerify: true}
