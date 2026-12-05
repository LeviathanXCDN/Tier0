package events

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// WindowsEvent represents a normalized Windows Event record decoded from XML or Chainsaw JSONL.
type WindowsEvent struct {
	ID       int
	RecordID uint64
	Created  string
	Provider string
	Computer string
	Channel  string
	Data     map[string]string
}

// Reader returns a streaming decoder function for either "xml" or "chainsaw-jsonl".
func Reader(r io.Reader, format string) func() (WindowsEvent, error) {
	if format == "chainsaw-jsonl" {
		return chainsawReader(r)
	}
	return xmlReader(r)
}

func chainsawReader(r io.Reader) func() (WindowsEvent, error) {
	decoder := json.NewDecoder(r)
	seen := false
	return func() (WindowsEvent, error) {
		var envelope struct {
			Event struct {
				System struct {
					ID       int    `json:"EventID"`
					RecordID uint64 `json:"EventRecordID"`
					Computer string `json:"Computer"`
					Channel  string `json:"Channel"`
					Created  struct {
						Value string `json:"SystemTime"`
					} `json:"TimeCreated_attributes"`
					Provider struct {
						Name string `json:"Name"`
					} `json:"Provider_attributes"`
				} `json:"System"`
				Data json.RawMessage `json:"EventData"`
			} `json:"Event"`
		}
		if err := decoder.Decode(&envelope); err != nil {
			if errors.Is(err, io.EOF) && !seen {
				return WindowsEvent{}, fmt.Errorf("empty Chainsaw JSONL export")
			}
			return WindowsEvent{}, err
		}
		seen = true
		system := envelope.Event.System
		ev := WindowsEvent{
			ID:       system.ID,
			RecordID: system.RecordID,
			Created:  system.Created.Value,
			Provider: system.Provider.Name,
			Computer: system.Computer,
			Channel:  system.Channel,
		}
		switch ev.ID {
		case 4728, 4732, 4756, 4729, 4733, 4757, 5136:
			var rawMap map[string]any
			if len(envelope.Event.Data) > 0 && string(envelope.Event.Data) != "null" {
				if err := json.Unmarshal(envelope.Event.Data, &rawMap); err != nil {
					return WindowsEvent{}, fmt.Errorf("record %d event data: %w", ev.RecordID, err)
				}
				ev.Data = make(map[string]string, len(rawMap))
				for k, v := range rawMap {
					if s, ok := v.(string); ok {
						ev.Data[k] = strings.TrimSpace(s)
					}
				}
			}
		}
		return ev, nil
	}
}

func xmlReader(r io.Reader) func() (WindowsEvent, error) {
	decoder := xml.NewDecoder(r)
	seen := false
	return func() (WindowsEvent, error) {
		for {
			token, err := decoder.Token()
			if err != nil {
				if errors.Is(err, io.EOF) && !seen {
					return WindowsEvent{}, fmt.Errorf("expected Windows Event XML")
				}
				return WindowsEvent{}, err
			}
			start, ok := token.(xml.StartElement)
			if !ok {
				continue
			}
			seen = true
			switch start.Name.Local {
			case "Events":
				continue
			case "Event":
				return decodeXMLEvent(decoder, &start)
			default:
				return WindowsEvent{}, fmt.Errorf("unexpected XML element %q", start.Name.Local)
			}
		}
	}
}

func decodeXMLEvent(decoder *xml.Decoder, start *xml.StartElement) (WindowsEvent, error) {
	var raw struct {
		ID       int    `xml:"System>EventID"`
		RecordID uint64 `xml:"System>EventRecordID"`
		Created  struct {
			Value string `xml:"SystemTime,attr"`
		} `xml:"System>TimeCreated"`
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"System>Provider"`
		Computer string `xml:"System>Computer"`
		Channel  string `xml:"System>Channel"`
		Data     []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if err := decoder.DecodeElement(&raw, start); err != nil {
		return WindowsEvent{}, err
	}
	data := make(map[string]string, len(raw.Data))
	for _, field := range raw.Data {
		data[field.Name] = strings.TrimSpace(field.Value)
	}
	return WindowsEvent{
		ID:       raw.ID,
		RecordID: raw.RecordID,
		Created:  raw.Created.Value,
		Provider: raw.Provider.Name,
		Computer: raw.Computer,
		Channel:  raw.Channel,
		Data:     data,
	}, nil
}
