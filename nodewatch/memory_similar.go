package nodewatch

import (
	"math"
	"sort"
	"strings"
	"unicode"
)

// Which notes are about the same thing. Notes are short and there are at most a few
// hundred, so words weighted by how rare they are among the notes are enough: no
// embedding model is needed. It only has to find candidates; the model decides.

const (
	// similarScore is the cosine from which two notes count as similar.
	similarScore = 0.3
	// Two notes also count as similar, whatever their texts say, when their names share a
	// word that sets them apart (a company, a tool, a message): one that at most rareInNames
	// names hold, and at most rareInNotes notes, or a tenth of them if that is more.
	rareInNames = 3
	rareInNotes = 6
)

type noteWords struct {
	name map[string]bool
	all  map[string]bool // name and text
}

func wordsOf(name, text string) noteWords {
	name = strings.TrimPrefix(strings.TrimPrefix(name, agentPrefix), operatorPrefix)
	w := noteWords{name: map[string]bool{}, all: map[string]bool{}}
	split := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	for _, s := range split(name) {
		if len(s) >= 3 {
			w.name[s], w.all[s] = true, true
		}
	}
	for _, s := range split(text) {
		if len(s) >= 3 {
			w.all[s] = true
		}
	}
	return w
}

// similarNotes returns the entries about the same thing as the note name/text, most
// similar first. An entry of that name is left out.
func similarNotes(entries []MemoryEntry, name, text string) []MemoryEntry {
	self := wordsOf(name, text)
	words := make([]noteWords, len(entries))
	holders := map[string]int{} // how many of the entries hold a word
	named := map[string]int{}   // how many hold it in their name
	for i, e := range entries {
		words[i] = wordsOf(e.Name, e.Text)
		for w := range words[i].all {
			holders[w]++
		}
		for w := range words[i].name {
			named[w]++
		}
	}
	weight := func(n noteWords, w string) float64 {
		// +1: a word only the new note holds has no holder among the entries.
		v := math.Log(1 + float64(len(entries)+1)/float64(holders[w]+1))
		if n.name[w] {
			v *= 2
		}
		return v
	}
	norm := func(n noteWords) float64 {
		var sum float64
		for w := range n.all {
			sum += weight(n, w) * weight(n, w)
		}
		return math.Sqrt(sum)
	}
	type scored struct {
		e     MemoryEntry
		score float64
	}
	var found []scored
	selfNorm := norm(self)
	for i, e := range entries {
		if e.Name == name {
			continue
		}
		var dot float64
		rare := false
		for w := range self.all {
			if words[i].all[w] {
				dot += weight(self, w) * weight(words[i], w)
				rare = rare || self.name[w] && words[i].name[w] && named[w] <= rareInNames && holders[w] <= max(rareInNotes, len(entries)/10)
			}
		}
		if dot == 0 {
			continue
		}
		if score := dot / (selfNorm * norm(words[i])); score >= similarScore || rare {
			found = append(found, scored{e, score})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].score > found[j].score })
	out := make([]MemoryEntry, len(found))
	for i, f := range found {
		out[i] = f.e
	}
	return out
}
