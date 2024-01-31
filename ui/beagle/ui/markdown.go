package ui

import (
	"beagle/beagle"
	gast "github.com/yuin/goldmark/ast"
	gparser "github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"strconv"
	"strings"
)

/*
 * The following replaces the href value in HTML generated markdown for CodeQL-produced links.
 * CodeQL-produced links have the following format: "Text about finding [reference](<int position>) some other text"
 */

type SarifAnchorTransformer struct {
	BeagleResult      *beagle.BeagleResult
	ResolveCodeqlLink func(linkId int) []byte
}

func NewSarifAnchorTransformer(or *beagle.BeagleResult) *SarifAnchorTransformer {
	return &SarifAnchorTransformer{
		BeagleResult: or,
		ResolveCodeqlLink: func(linkId int) []byte {
			return []byte("/how-to-result-analysis")
		},
	}
}

func (a *SarifAnchorTransformer) processLink(link *gast.Link) {
	if v, err := strconv.Atoi(string(link.Destination)); err == nil { // We are dealing with a CodeQL produced link
		link.Destination = a.ResolveCodeqlLink(v) // Transform that link value
	} else if strings.HasPrefix(string(link.Destination), "https://") { // This is a URL to some external resource, we want this to open in a new tab
		link.SetAttributeString("target", []byte("_blank"))
		link.SetAttributeString("rel", []byte("noopener"))
	}
}

func (a *SarifAnchorTransformer) Transform(node *gast.Document, _ text.Reader, _ gparser.Context) {
	for nn := node.FirstChild(); nn != nil; nn = nn.NextSibling() { // For all nodes in the AST
		if nn.Kind() == gast.KindParagraph { // If we're dealing with a paragraph
			for child := nn.FirstChild(); child != nil; child = child.NextSibling() { // For all nodes in the paragraph
				if child.Kind() == gast.KindLink { // If it is a link
					a.processLink(child.(*gast.Link))
				}
			}
		}
	}
}
