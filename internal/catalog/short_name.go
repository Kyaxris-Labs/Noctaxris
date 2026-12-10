package catalog

import "sync"

var (
	shortOwnersOnce sync.Once
	shortOwners     map[string][]string
)

func loadShortOwners() {
	shortOwners = make(map[string][]string, len(knownActions))
	for action := range knownActions {
		svc, name, ok := cutAction(action)
		if !ok {
			continue
		}
		shortOwners[name] = append(shortOwners[name], svc)
	}
}

func cutAction(action string) (string, string, bool) {
	for i := 0; i < len(action); i++ {
		if action[i] == ':' {
			if i == 0 || i == len(action)-1 {
				return "", "", false
			}
			return action[:i], action[i+1:], true
		}
	}
	return "", "", false
}

// ShortNameOwners returns the catalog service prefixes that publish shortName
// as an IAM action. The slice is empty when the short name is not a catalog
// action. Callers must not modify the returned slice.
func ShortNameOwners(shortName string) []string {
	shortOwnersOnce.Do(loadShortOwners)
	return shortOwners[shortName]
}
