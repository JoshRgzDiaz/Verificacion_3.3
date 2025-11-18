package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
)

var (
	xsltDir      = `E:\PRUEBA XML\Cade_Original3_3`
	xsltFile     = `cadenaoriginal 3_3.xslt`
	xmlFolder    = `..\3_3`
	maxParalelos = 10 // Número de archivos a procesar simultáneamente
)

func main() {
	inicio := time.Now()

	// Buscar xsltproc
	xsltproc, err := exec.LookPath("xsltproc")
	if err != nil {
		xsltproc = `C:\ProgramData\chocolatey\bin\xsltproc.exe`
		if _, err := os.Stat(xsltproc); err != nil {
			fmt.Println("Error: xsltproc no encontrado")
			return
		}
	}

	xsltPath := filepath.Join(xsltDir, xsltFile)
	carpeta, _ := filepath.Abs(xmlFolder)

	// Buscar archivos XML
	archivos := []string{}
	filepath.WalkDir(carpeta, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".xml") {
			archivos = append(archivos, path)
		}
		return nil
	})

	if len(archivos) == 0 {
		fmt.Println("No se encontraron archivos XML")
		return
	}

	fmt.Printf("Procesando %d archivos en paralelo (max %d simultáneos)...\n\n", len(archivos), maxParalelos)

	// Variables para resultados
	var mutex sync.Mutex
	ok := 0
	fail := 0

	// Controlar concurrencia
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParalelos)

	// Procesar archivos en paralelo
	for _, archivo := range archivos {
		wg.Add(1)
		sem <- struct{}{} // Adquirir slot

		go func(path string) {
			defer wg.Done()
			defer func() { <-sem }() // Liberar slot

			if verificar(xsltproc, xsltPath, path) {
				mutex.Lock()
				ok++
				mutex.Unlock()
			} else {
				mutex.Lock()
				fail++
				mutex.Unlock()
			}
		}(archivo)
	}

	wg.Wait()

	// Resumen
	total := time.Since(inicio).Seconds()
	fmt.Println("\n----------------------------------------")
	fmt.Printf("OK:     %d\n", ok)
	fmt.Printf("ERROR:  %d\n", fail)
	fmt.Printf("Total:  %d\n", len(archivos))
	fmt.Printf("\nTiempo: %.2f segundos (%.2fs por archivo)\n", total, total/float64(len(archivos)))
}

func verificar(xsltproc, xsltPath, xmlPath string) bool {
	inicio := time.Now()
	nombre := filepath.Base(xmlPath)

	// Cargar XML
	doc := etree.NewDocument()
	if err := doc.ReadFromFile(xmlPath); err != nil {
		fmt.Printf("ERROR %s: no se pudo leer\n", nombre)
		return false
	}

	// Generar cadena original con XSLT
	cmd := exec.Command(xsltproc, xsltPath, xmlPath)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		fmt.Printf("ERROR %s: fallo XSLT\n", nombre)
		return false
	}

	// Limpiar cadena (eliminar saltos de línea)
	cadena := out.String()
	cadena = strings.ReplaceAll(cadena, "\r\n", "")
	cadena = strings.ReplaceAll(cadena, "\n", "")
	cadena = strings.ReplaceAll(cadena, "\r", "")
	cadena = strings.TrimSpace(cadena)

	// Extraer certificado y sellos del XML
	root := doc.Root()
	if root == nil {
		fmt.Printf("ERROR %s: XML invalido\n", nombre)
		return false
	}

	certificadoB64 := root.SelectAttrValue("Certificado", "")
	selloB64 := root.SelectAttrValue("Sello", "")

	if certificadoB64 == "" || selloB64 == "" {
		fmt.Printf("ERROR %s: faltan datos\n", nombre)
		return false
	}

	// Decodificar certificado
	certBytes, err := base64.StdEncoding.DecodeString(certificadoB64)
	if err != nil {
		fmt.Printf("ERROR %s: certificado invalido\n", nombre)
		return false
	}

	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		fmt.Printf("ERROR %s: certificado corrupto\n", nombre)
		return false
	}

	// Obtener clave publica
	pubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		fmt.Printf("ERROR %s: clave no es RSA\n", nombre)
		return false
	}

	// Decodificar sello
	selloBytes, err := base64.StdEncoding.DecodeString(selloB64)
	if err != nil {
		fmt.Printf("ERROR %s: sello invalido\n", nombre)
		return false
	}

	// Verificar firma
	hash := sha256.Sum256([]byte(cadena))
	err = rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], selloBytes)

	tiempo := time.Since(inicio).Seconds()

	if err != nil {
		fmt.Printf("ERROR %s: verificacion fallo (%.2fs)\n", nombre, tiempo)
		return false
	}

	fmt.Printf("OK    %s (%.2fs)\n", nombre, tiempo)
	//fmt.Printf("      Cadena: %s\n", cadena)
	//fmt.Printf("      Certificado: %s\n", certificadoB64)
	//fmt.Printf("   sello: %s\n", selloB64)
	return true
}
