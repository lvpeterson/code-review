// Declaration-only stand-in for github.com/sirupsen/logrus, written from its
// public API. Bodies panic. Used only when the real package is absent.
package logrus

import (
	"context"
	"io"
)

type Level uint32

const (
	PanicLevel Level = iota
	FatalLevel
	ErrorLevel
	WarnLevel
	InfoLevel
	DebugLevel
	TraceLevel
)

func ParseLevel(lvl string) (Level, error) { panic("stub") }
func (level Level) String() string         { panic("stub") }

type Fields map[string]interface{}

type Formatter interface {
	Format(*Entry) ([]byte, error)
}

type Hook interface {
	Levels() []Level
	Fire(*Entry) error
}

type JSONFormatter struct {
	TimestampFormat string
	PrettyPrint     bool
}

func (f *JSONFormatter) Format(entry *Entry) ([]byte, error) { panic("stub") }

type TextFormatter struct {
	DisableColors   bool
	FullTimestamp   bool
	TimestampFormat string
}

func (f *TextFormatter) Format(entry *Entry) ([]byte, error) { panic("stub") }

type Logger struct {
	Out       io.Writer
	Hooks     map[Level][]Hook
	Formatter Formatter
	Level     Level
}

type Entry struct {
	Logger  *Logger
	Data    Fields
	Message string
	Level   Level
}

func New() *Logger                                   { panic("stub") }
func StandardLogger() *Logger                        { panic("stub") }
func SetLevel(level Level)                           { panic("stub") }
func GetLevel() Level                                { panic("stub") }
func SetFormatter(formatter Formatter)               { panic("stub") }
func SetOutput(out io.Writer)                        { panic("stub") }
func AddHook(hook Hook)                              { panic("stub") }
func WithField(key string, value interface{}) *Entry { panic("stub") }
func WithFields(fields Fields) *Entry                { panic("stub") }
func WithError(err error) *Entry                     { panic("stub") }
func WithContext(ctx context.Context) *Entry         { panic("stub") }

func (logger *Logger) SetLevel(level Level)                           { panic("stub") }
func (logger *Logger) SetFormatter(formatter Formatter)               { panic("stub") }
func (logger *Logger) SetOutput(output io.Writer)                     { panic("stub") }
func (logger *Logger) AddHook(hook Hook)                              { panic("stub") }
func (logger *Logger) WithField(key string, value interface{}) *Entry { panic("stub") }
func (logger *Logger) WithFields(fields Fields) *Entry                { panic("stub") }
func (logger *Logger) WithError(err error) *Entry                     { panic("stub") }
func (logger *Logger) WithContext(ctx context.Context) *Entry         { panic("stub") }
func (logger *Logger) Writer() *io.PipeWriter                         { panic("stub") }

func (entry *Entry) WithField(key string, value interface{}) *Entry { panic("stub") }
func (entry *Entry) WithFields(fields Fields) *Entry                { panic("stub") }
func (entry *Entry) WithError(err error) *Entry                     { panic("stub") }
func (entry *Entry) WithContext(ctx context.Context) *Entry         { panic("stub") }
func (entry *Entry) String() (string, error)                        { panic("stub") }

func Trace(args ...interface{})                                             { panic("stub") }
func Tracef(format string, args ...interface{})                             { panic("stub") }
func Traceln(args ...interface{})                                           { panic("stub") }
func Debug(args ...interface{})                                             { panic("stub") }
func Debugf(format string, args ...interface{})                             { panic("stub") }
func Debugln(args ...interface{})                                           { panic("stub") }
func Info(args ...interface{})                                              { panic("stub") }
func Infof(format string, args ...interface{})                              { panic("stub") }
func Infoln(args ...interface{})                                            { panic("stub") }
func Warn(args ...interface{})                                              { panic("stub") }
func Warnf(format string, args ...interface{})                              { panic("stub") }
func Warnln(args ...interface{})                                            { panic("stub") }
func Warning(args ...interface{})                                           { panic("stub") }
func Warningf(format string, args ...interface{})                           { panic("stub") }
func Warningln(args ...interface{})                                         { panic("stub") }
func Error(args ...interface{})                                             { panic("stub") }
func Errorf(format string, args ...interface{})                             { panic("stub") }
func Errorln(args ...interface{})                                           { panic("stub") }
func Fatal(args ...interface{})                                             { panic("stub") }
func Fatalf(format string, args ...interface{})                             { panic("stub") }
func Fatalln(args ...interface{})                                           { panic("stub") }
func Panic(args ...interface{})                                             { panic("stub") }
func Panicf(format string, args ...interface{})                             { panic("stub") }
func Panicln(args ...interface{})                                           { panic("stub") }
func Print(args ...interface{})                                             { panic("stub") }
func Printf(format string, args ...interface{})                             { panic("stub") }
func Println(args ...interface{})                                           { panic("stub") }
func Log(level Level, args ...interface{})                                  { panic("stub") }
func Logf(level Level, format string, args ...interface{})                  { panic("stub") }
func Logln(level Level, args ...interface{})                                { panic("stub") }
func (logger *Logger) Trace(args ...interface{})                            { panic("stub") }
func (logger *Logger) Tracef(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Traceln(args ...interface{})                          { panic("stub") }
func (logger *Logger) Debug(args ...interface{})                            { panic("stub") }
func (logger *Logger) Debugf(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Debugln(args ...interface{})                          { panic("stub") }
func (logger *Logger) Info(args ...interface{})                             { panic("stub") }
func (logger *Logger) Infof(format string, args ...interface{})             { panic("stub") }
func (logger *Logger) Infoln(args ...interface{})                           { panic("stub") }
func (logger *Logger) Warn(args ...interface{})                             { panic("stub") }
func (logger *Logger) Warnf(format string, args ...interface{})             { panic("stub") }
func (logger *Logger) Warnln(args ...interface{})                           { panic("stub") }
func (logger *Logger) Warning(args ...interface{})                          { panic("stub") }
func (logger *Logger) Warningf(format string, args ...interface{})          { panic("stub") }
func (logger *Logger) Warningln(args ...interface{})                        { panic("stub") }
func (logger *Logger) Error(args ...interface{})                            { panic("stub") }
func (logger *Logger) Errorf(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Errorln(args ...interface{})                          { panic("stub") }
func (logger *Logger) Fatal(args ...interface{})                            { panic("stub") }
func (logger *Logger) Fatalf(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Fatalln(args ...interface{})                          { panic("stub") }
func (logger *Logger) Panic(args ...interface{})                            { panic("stub") }
func (logger *Logger) Panicf(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Panicln(args ...interface{})                          { panic("stub") }
func (logger *Logger) Print(args ...interface{})                            { panic("stub") }
func (logger *Logger) Printf(format string, args ...interface{})            { panic("stub") }
func (logger *Logger) Println(args ...interface{})                          { panic("stub") }
func (logger *Logger) Log(level Level, args ...interface{})                 { panic("stub") }
func (logger *Logger) Logf(level Level, format string, args ...interface{}) { panic("stub") }
func (logger *Logger) Logln(level Level, args ...interface{})               { panic("stub") }
func (entry *Entry) Trace(args ...interface{})                              { panic("stub") }
func (entry *Entry) Tracef(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Traceln(args ...interface{})                            { panic("stub") }
func (entry *Entry) Debug(args ...interface{})                              { panic("stub") }
func (entry *Entry) Debugf(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Debugln(args ...interface{})                            { panic("stub") }
func (entry *Entry) Info(args ...interface{})                               { panic("stub") }
func (entry *Entry) Infof(format string, args ...interface{})               { panic("stub") }
func (entry *Entry) Infoln(args ...interface{})                             { panic("stub") }
func (entry *Entry) Warn(args ...interface{})                               { panic("stub") }
func (entry *Entry) Warnf(format string, args ...interface{})               { panic("stub") }
func (entry *Entry) Warnln(args ...interface{})                             { panic("stub") }
func (entry *Entry) Warning(args ...interface{})                            { panic("stub") }
func (entry *Entry) Warningf(format string, args ...interface{})            { panic("stub") }
func (entry *Entry) Warningln(args ...interface{})                          { panic("stub") }
func (entry *Entry) Error(args ...interface{})                              { panic("stub") }
func (entry *Entry) Errorf(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Errorln(args ...interface{})                            { panic("stub") }
func (entry *Entry) Fatal(args ...interface{})                              { panic("stub") }
func (entry *Entry) Fatalf(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Fatalln(args ...interface{})                            { panic("stub") }
func (entry *Entry) Panic(args ...interface{})                              { panic("stub") }
func (entry *Entry) Panicf(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Panicln(args ...interface{})                            { panic("stub") }
func (entry *Entry) Print(args ...interface{})                              { panic("stub") }
func (entry *Entry) Printf(format string, args ...interface{})              { panic("stub") }
func (entry *Entry) Println(args ...interface{})                            { panic("stub") }
func (entry *Entry) Log(level Level, args ...interface{})                   { panic("stub") }
func (entry *Entry) Logf(level Level, format string, args ...interface{})   { panic("stub") }
func (entry *Entry) Logln(level Level, args ...interface{})                 { panic("stub") }

type StdLogger interface {
	Trace(args ...interface{})
	Tracef(format string, args ...interface{})
	Traceln(args ...interface{})
	Debug(args ...interface{})
	Debugf(format string, args ...interface{})
	Debugln(args ...interface{})
	Info(args ...interface{})
	Infof(format string, args ...interface{})
	Infoln(args ...interface{})
	Warn(args ...interface{})
	Warnf(format string, args ...interface{})
	Warnln(args ...interface{})
	Warning(args ...interface{})
	Warningf(format string, args ...interface{})
	Warningln(args ...interface{})
	Error(args ...interface{})
	Errorf(format string, args ...interface{})
	Errorln(args ...interface{})
	Fatal(args ...interface{})
	Fatalf(format string, args ...interface{})
	Fatalln(args ...interface{})
	Panic(args ...interface{})
	Panicf(format string, args ...interface{})
	Panicln(args ...interface{})
	Print(args ...interface{})
	Printf(format string, args ...interface{})
	Println(args ...interface{})
}
type FieldLogger interface {
	WithField(key string, value interface{}) *Entry
	WithFields(fields Fields) *Entry
	WithError(err error) *Entry
	Trace(args ...interface{})
	Tracef(format string, args ...interface{})
	Traceln(args ...interface{})
	Debug(args ...interface{})
	Debugf(format string, args ...interface{})
	Debugln(args ...interface{})
	Info(args ...interface{})
	Infof(format string, args ...interface{})
	Infoln(args ...interface{})
	Warn(args ...interface{})
	Warnf(format string, args ...interface{})
	Warnln(args ...interface{})
	Warning(args ...interface{})
	Warningf(format string, args ...interface{})
	Warningln(args ...interface{})
	Error(args ...interface{})
	Errorf(format string, args ...interface{})
	Errorln(args ...interface{})
	Fatal(args ...interface{})
	Fatalf(format string, args ...interface{})
	Fatalln(args ...interface{})
	Panic(args ...interface{})
	Panicf(format string, args ...interface{})
	Panicln(args ...interface{})
	Print(args ...interface{})
	Printf(format string, args ...interface{})
	Println(args ...interface{})
}
type Ext1FieldLogger interface {
	WithField(key string, value interface{}) *Entry
	WithFields(fields Fields) *Entry
	WithError(err error) *Entry
	Trace(args ...interface{})
	Tracef(format string, args ...interface{})
	Traceln(args ...interface{})
	Debug(args ...interface{})
	Debugf(format string, args ...interface{})
	Debugln(args ...interface{})
	Info(args ...interface{})
	Infof(format string, args ...interface{})
	Infoln(args ...interface{})
	Warn(args ...interface{})
	Warnf(format string, args ...interface{})
	Warnln(args ...interface{})
	Warning(args ...interface{})
	Warningf(format string, args ...interface{})
	Warningln(args ...interface{})
	Error(args ...interface{})
	Errorf(format string, args ...interface{})
	Errorln(args ...interface{})
	Fatal(args ...interface{})
	Fatalf(format string, args ...interface{})
	Fatalln(args ...interface{})
	Panic(args ...interface{})
	Panicf(format string, args ...interface{})
	Panicln(args ...interface{})
	Print(args ...interface{})
	Printf(format string, args ...interface{})
	Println(args ...interface{})
	Log(level Level, args ...interface{})
}
