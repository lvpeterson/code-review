// Declaration-only stand-in for go.uber.org/zap, written from its public API.
// Bodies panic. Used only when the real package is absent.
package zap

import "time"

type Field struct {
	Key string
}

func String(key string, val string) Field          { panic("stub") }
func Strings(key string, ss []string) Field        { panic("stub") }
func Int(key string, val int) Field                { panic("stub") }
func Int64(key string, val int64) Field            { panic("stub") }
func Bool(key string, val bool) Field              { panic("stub") }
func Float64(key string, val float64) Field        { panic("stub") }
func Duration(key string, val time.Duration) Field { panic("stub") }
func Time(key string, val time.Time) Field         { panic("stub") }
func Error(err error) Field                        { panic("stub") }
func Any(key string, value interface{}) Field      { panic("stub") }

type Config struct {
	Level       interface{}
	Development bool
	Encoding    string
}

type Option interface{}

func NewProduction(options ...Option) (*Logger, error)  { panic("stub") }
func NewDevelopment(options ...Option) (*Logger, error) { panic("stub") }
func NewExample(options ...Option) *Logger              { panic("stub") }
func NewNop() *Logger                                   { panic("stub") }
func L() *Logger                                        { panic("stub") }
func S() *SugaredLogger                                 { panic("stub") }
func ReplaceGlobals(logger *Logger) func()              { panic("stub") }

type Logger struct{}

func (log *Logger) Sugar() *SugaredLogger              { panic("stub") }
func (log *Logger) Named(s string) *Logger             { panic("stub") }
func (log *Logger) With(fields ...Field) *Logger       { panic("stub") }
func (log *Logger) Debug(msg string, fields ...Field)  { panic("stub") }
func (log *Logger) Info(msg string, fields ...Field)   { panic("stub") }
func (log *Logger) Warn(msg string, fields ...Field)   { panic("stub") }
func (log *Logger) Error(msg string, fields ...Field)  { panic("stub") }
func (log *Logger) DPanic(msg string, fields ...Field) { panic("stub") }
func (log *Logger) Panic(msg string, fields ...Field)  { panic("stub") }
func (log *Logger) Fatal(msg string, fields ...Field)  { panic("stub") }
func (log *Logger) Sync() error                        { panic("stub") }

type SugaredLogger struct{}

func (s *SugaredLogger) Desugar() *Logger                                { panic("stub") }
func (s *SugaredLogger) Named(name string) *SugaredLogger                { panic("stub") }
func (s *SugaredLogger) With(args ...interface{}) *SugaredLogger         { panic("stub") }
func (s *SugaredLogger) Debug(args ...interface{})                       { panic("stub") }
func (s *SugaredLogger) Info(args ...interface{})                        { panic("stub") }
func (s *SugaredLogger) Warn(args ...interface{})                        { panic("stub") }
func (s *SugaredLogger) Error(args ...interface{})                       { panic("stub") }
func (s *SugaredLogger) DPanic(args ...interface{})                      { panic("stub") }
func (s *SugaredLogger) Panic(args ...interface{})                       { panic("stub") }
func (s *SugaredLogger) Fatal(args ...interface{})                       { panic("stub") }
func (s *SugaredLogger) Debugf(template string, args ...interface{})     { panic("stub") }
func (s *SugaredLogger) Infof(template string, args ...interface{})      { panic("stub") }
func (s *SugaredLogger) Warnf(template string, args ...interface{})      { panic("stub") }
func (s *SugaredLogger) Errorf(template string, args ...interface{})     { panic("stub") }
func (s *SugaredLogger) DPanicf(template string, args ...interface{})    { panic("stub") }
func (s *SugaredLogger) Panicf(template string, args ...interface{})     { panic("stub") }
func (s *SugaredLogger) Fatalf(template string, args ...interface{})     { panic("stub") }
func (s *SugaredLogger) Debugw(msg string, keysAndValues ...interface{}) { panic("stub") }
func (s *SugaredLogger) Infow(msg string, keysAndValues ...interface{})  { panic("stub") }
func (s *SugaredLogger) Warnw(msg string, keysAndValues ...interface{})  { panic("stub") }
func (s *SugaredLogger) Errorw(msg string, keysAndValues ...interface{}) { panic("stub") }
func (s *SugaredLogger) Sync() error                                     { panic("stub") }
