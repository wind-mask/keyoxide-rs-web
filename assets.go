package main

import "embed"

//go:embed templates/*.html
var assets embed.FS

//go:embed static/*
var staticFiles embed.FS
