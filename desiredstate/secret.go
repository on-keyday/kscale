package desiredstate

// SecretStatus says what an apply did with a sensitive field, without its value: "set"
// (the request had one), "kept" (it had none, and the stored one stays) or "none" (it had
// none, and nothing is stored). The generated stores answer it as secret_status.
func SecretStatus(given, stored string) string {
	switch {
	case given != "":
		return "set"
	case stored != "":
		return "kept"
	default:
		return "none"
	}
}
