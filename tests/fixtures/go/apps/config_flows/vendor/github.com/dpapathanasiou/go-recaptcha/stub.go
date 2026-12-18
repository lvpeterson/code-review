// Package recaptcha is a signature-only stand-in for the fixture.
package recaptcha

func Confirm(remoteIP, response string) (bool, error) { return true, nil }
