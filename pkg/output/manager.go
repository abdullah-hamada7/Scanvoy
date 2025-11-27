package output

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/scanvoy/scanvoy/pkg/output/formats"
	"github.com/scanvoy/scanvoy/pkg/scan"
)

type OutputFormat string

const (
	FormatNormal OutputFormat = "normal"
	FormatJSON   OutputFormat = "json"
	FormatXML    OutputFormat = "xml"
	FormatGrep   OutputFormat = "grepable"
)

type Formatter interface {
	Format(w io.Writer, results []scan.HostResult, startTime, endTime time.Time) error
}

type Manager struct {
	outputs map[OutputFormat]string
	append  bool
}

func NewManager() *Manager {
	return &Manager{
		outputs: make(map[OutputFormat]string),
		append:  false,
	}
}

func (m *Manager) AddOutput(format OutputFormat, filename string) {
	m.outputs[format] = filename
}

func (m *Manager) SetAppend(append bool) {
	m.append = append
}

func (m *Manager) WriteResults(results []scan.HostResult, startTime, endTime time.Time) error {
	for format, filename := range m.outputs {
		if err := m.writeOutput(format, filename, results, startTime, endTime); err != nil {
			return err
		}
	}

	if len(m.outputs) == 0 {
		return m.writeStdout(FormatNormal, results, startTime, endTime)
	}

	return nil
}

func (m *Manager) writeOutput(format OutputFormat, filename string, results []scan.HostResult, startTime, endTime time.Time) error {
	flags := os.O_CREATE | os.O_WRONLY
	if m.append {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}

	file, err := os.OpenFile(filename, flags, 0644)
	if err != nil {
		return fmt.Errorf("failed to open output file %s: %w", filename, err)
	}
	defer file.Close()

	formatter := m.getFormatter(format)
	return formatter.Format(file, results, startTime, endTime)
}

func (m *Manager) writeStdout(format OutputFormat, results []scan.HostResult, startTime, endTime time.Time) error {
	formatter := m.getFormatter(format)
	return formatter.Format(os.Stdout, results, startTime, endTime)
}

func (m *Manager) getFormatter(format OutputFormat) Formatter {
	switch format {
	case FormatJSON:
		return formats.NewJSONFormatter()
	case FormatNormal:
		fallthrough
	default:
		return formats.NewNormalFormatter()
	}
}
