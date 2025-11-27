package utils

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

type LogLevel int

const (
	DEBUG LogLevel = iota
	INFO
	WARN
	ERROR
	FATAL
)

var levelNames = map[LogLevel]string{
	DEBUG: "DEBUG",
	INFO:  "INFO",
	WARN:  "WARN",
	ERROR: "ERROR",
	FATAL: "FATAL",
}

var levelColors = map[LogLevel]string{
	DEBUG: "\033[36m",
	INFO:  "\033[32m",
	WARN:  "\033[33m",
	ERROR: "\033[31m",
	FATAL: "\033[35m",
}

const colorReset = "\033[0m"

type Logger struct {
	level      LogLevel
	useColor   bool
	mu         sync.Mutex
	output     io.Writer
	errorOut   io.Writer
	jsonFormat bool
}

var defaultLogger *Logger
var once sync.Once

func InitLogger(level LogLevel, useColor bool, jsonFormat bool) {
	once.Do(func() {
		defaultLogger = &Logger{
			level:      level,
			useColor:   useColor,
			output:     os.Stdout,
			errorOut:   os.Stderr,
			jsonFormat: jsonFormat,
		}
	})
}

func GetLogger() *Logger {
	if defaultLogger == nil {
		InitLogger(INFO, true, false)
	}
	return defaultLogger
}

func (l *Logger) SetLevel(level LogLevel) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

func (l *Logger) SetOutput(w io.Writer, errW io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.output = w
	l.errorOut = errW
}

func (l *Logger) log(level LogLevel, format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if level < l.level {
		return
	}

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	message := fmt.Sprintf(format, args...)

	var output io.Writer
	if level >= ERROR {
		output = l.errorOut
	} else {
		output = l.output
	}

	if l.jsonFormat {
		fmt.Fprintf(output, `{"timestamp":"%s","level":"%s","message":"%s"}`+"\n",
			timestamp, levelNames[level], message)
	} else {
		levelStr := levelNames[level]
		if l.useColor {
			levelStr = levelColors[level] + levelStr + colorReset
		}
		fmt.Fprintf(output, "[%s] [%s] %s\n", timestamp, levelStr, message)
	}

	if level == FATAL {
		os.Exit(1)
	}
}

func (l *Logger) Debug(format string, args ...interface{}) {
	l.log(DEBUG, format, args...)
}

func (l *Logger) Info(format string, args ...interface{}) {
	l.log(INFO, format, args...)
}

func (l *Logger) Warn(format string, args ...interface{}) {
	l.log(WARN, format, args...)
}

func (l *Logger) Error(format string, args ...interface{}) {
	l.log(ERROR, format, args...)
}

func (l *Logger) Fatal(format string, args ...interface{}) {
	l.log(FATAL, format, args...)
}

func Debug(format string, args ...interface{}) {
	GetLogger().Debug(format, args...)
}

func Info(format string, args ...interface{}) {
	GetLogger().Info(format, args...)
}

func Warn(format string, args ...interface{}) {
	GetLogger().Warn(format, args...)
}

func Error(format string, args ...interface{}) {
	GetLogger().Error(format, args...)
}

func Fatal(format string, args ...interface{}) {
	GetLogger().Fatal(format, args...)
}

func SetLevel(level LogLevel) {
	GetLogger().SetLevel(level)
}

func init() {
	log.SetFlags(0)
	log.SetOutput(io.Discard)
}
