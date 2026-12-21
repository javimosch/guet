module example.com/rep

go 1.21

require (
	github.com/foo/lib v1.2.0
	github.com/bar/other v2.0.0+incompatible // indirect
	example.com/local v0.0.0
	github.com/old/pkg v1.0.0
)

replace example.com/local => ../local

replace github.com/old/pkg v1.0.0 => github.com/fork/pkg v1.0.5
