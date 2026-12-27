package bad

import "example.test/notthere/pkg"

// Run uses a missing package.
func Run() string { return pkg.Name() }

// Helper is fine on its own.
func Helper() int { return 1 }
