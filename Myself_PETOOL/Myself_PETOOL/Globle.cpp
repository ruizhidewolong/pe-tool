#define _CRT_SECURE_NO_WARNINGS
#include "Globle.h"
#include <cstdio>
#include "code.h"
#include <corecrt_malloc.h>
#include <vcruntime_string.h>
char shellCode[] = {
	0x6A,00,0x6A,00,0x6A,00,0x6A,00,
	0xE8,00,00,00,00,
	0xE9,00,00,00,00
};
int ReadPEFile(char* lpszFile, void** pFileBuffer) {
	int filesize;
	FILE* pfile;
	pfile = fopen(lpszFile, "rb");
	if (!pfile) {
		printf("open fail");
		return 0;
	};
	fseek(pfile, 0, SEEK_END);
	filesize = ftell(pfile);
	*pFileBuffer = malloc(filesize);
	if (!*pFileBuffer) {
		printf("分配空间失败");
		return 0;
	}
	fseek(pfile, 0, SEEK_SET);
	clearerr(pfile);
	size_t read = fread(*pFileBuffer, 1, filesize, pfile);
	fclose(pfile);
	return filesize;
}
int CopyFileBufferToImageBuffer(void* pFileBuffer, void** pImageBuffer, PE_type* PE, Section_table* PE_Section) {
	int image_buffer_size = 0;
	*pImageBuffer = malloc((*PE->SizeOfImage) * sizeof(char));
	if (!*pImageBuffer) {
		printf("内存分配失败");
		return 0;
	}
	memset(*pImageBuffer, 0, *PE->SizeOfImage);
	memcpy(*pImageBuffer,pFileBuffer,*PE->SizeOfHeaders);
	for (int i = 0; i < *PE->NumberOfSection; i++) {
        memcpy((void*)((char*)*pImageBuffer+PE_Section[i].VirtualAddress), (void*)((char*)pFileBuffer + PE_Section[i].PointerToRawData), PE_Section[i].SizeOfRawData);
	}
	
	return image_buffer_size;
}
int CopyImageBufferToImageNewBuffer(void* pImageBuffer, void** pImageNewBuffer, int Imagesize,int extend) {
	*pImageNewBuffer = malloc(Imagesize * sizeof(char) + extend);
	memset(pImageNewBuffer, 0, Imagesize * sizeof(char) + extend);
	memcpy(*pImageNewBuffer, pImageBuffer, Imagesize * sizeof(char) + extend);
	return Imagesize * sizeof(char) + extend;
}
int CopyImageBufferToNewBuffer(void* pImageBuffer, void** pNewBuffer, PE_type* PE, Section_table* PE_Section,int filesize) {
	int file_buffer_size = 0;
	*pNewBuffer = malloc(filesize * sizeof(char));
	if (!*pNewBuffer) {
		printf("内存分配失败");
		return 0;
	}
	memset(*pNewBuffer, 0, filesize * sizeof(char));
	memcpy(*pNewBuffer, pImageBuffer, *PE->SizeOfHeaders);
	for (int i = 0; i < *PE->NumberOfSection; i++) {
		memcpy((void*)((char*)*pNewBuffer +  PE_Section[i].PointerToRawData), (void*)((char*)pImageBuffer +PE_Section[i].VirtualAddress), PE_Section[i].SizeOfRawData);
	}
	return file_buffer_size;
}
bool MemeryTOFile(void* pMemBuffer, size_t size, char* lpszFile) {
	bool result=0;
	FILE* pfile;
	pfile = fopen(lpszFile, "wb");
	fwrite(pMemBuffer,sizeof(char),size,pfile);
	fclose(pfile);
	return result;
}
int RvaToFileOffset(Section_table* PE_Section,int NumberOfSection,int dwRva) {
	if (dwRva == 0)return 0;
	for (int i = 0; i < NumberOfSection; i++) {
		if (PE_Section[i].VirtualAddress > dwRva ) {
			return dwRva - PE_Section[i - 1].VirtualAddress + PE_Section[i - 1].PointerToRawData;
		};
	}
	if (PE_Section[NumberOfSection-1].VirtualAddress + PE_Section[NumberOfSection-1].Misc.VirtualSize >= dwRva) {
		return dwRva - PE_Section[NumberOfSection-1].VirtualAddress + PE_Section[NumberOfSection-1].PointerToRawData;
	};
	return 0;
}