#include "test.h"
#include <iostream>
#include"code.h"
#include"Globle.h"
#define read_path "D:/win7/Notepad/Notepad_itmop/Notepadwin7.exe" 
#define writer_path "D:/win7/Notepad/Notepad_itmop/Notepadwin71.exe" 
typedef void (*Callback)();
void read_PE() {
	const char* file_path = read_path;
	void* pFileBuffer = NULL;
	PE_type PE;
	export_table_type export_table;
	int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
	PE_tool(pFileBuffer, &PE);
	Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
	Section_tool(pFileBuffer, PE_Section, &PE);
	export_table_tool(pFileBuffer, &export_table, PE_Section, PE);
	Relocation_table(pFileBuffer, PE_Section, PE);
	free(pFileBuffer);
}
void read_and_writer(){
const char* file_path = read_path;
const char* new_file_path = writer_path;
void* pFileBuffer = NULL;
void* ImageBuffer = NULL;
void* newBuffer = NULL;
PE_type PE;
int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
PE_tool(pFileBuffer, &PE);
Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
Section_tool(pFileBuffer, PE_Section, &PE);
CopyFileBufferToImageBuffer(pFileBuffer, &ImageBuffer, &PE, PE_Section);
CopyImageBufferToNewBuffer(ImageBuffer, &newBuffer, &PE, PE_Section, filesize);
MemeryTOFile(newBuffer, filesize, (char*)new_file_path);
free(newBuffer);
free(pFileBuffer);
free(ImageBuffer);
}
void ExtendSection(){
	const char* file_path = read_path;
	const char* new_file_path = writer_path;
	void* pFileBuffer = NULL;
	void* ImageBuffer = NULL;
	void* ImageNewBuffer = NULL;
	void* newBuffer = NULL;
	PE_type PE;
	int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
	PE_tool(pFileBuffer, &PE);
	Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
	Section_tool(pFileBuffer, PE_Section, &PE);
	CopyFileBufferToImageBuffer(pFileBuffer, &ImageBuffer, &PE, PE_Section);
	CopyImageBufferToImageNewBuffer(ImageBuffer, &ImageNewBuffer, *PE.SizeOfImage, 1000);
	CopyImageBufferToNewBuffer(ImageBuffer, &newBuffer, &PE, PE_Section, filesize);
	MemeryTOFile(newBuffer, filesize, (char*)new_file_path);
	free(newBuffer);
	free(pFileBuffer);
	free(ImageBuffer);
}
void Move_Relocation_export() {
	const char* file_path = read_path;
	void* pFileBuffer = NULL;
	PE_type PE;
	export_table_type export_table;
	int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
	PE_tool(pFileBuffer, &PE);
	Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
	Section_tool(pFileBuffer, PE_Section, &PE);
	move_export_table_tool(pFileBuffer, &export_table, PE_Section, PE);
	export_table_tool(pFileBuffer,&export_table, PE_Section, PE);
	MemeryTOFile(pFileBuffer, filesize, (char*)writer_path);
	//Relocation_table(pFileBuffer, PE_Section, PE);
	free(pFileBuffer);
}
void AddSection(int AddSection_size) {
	const char* file_path = read_path;
	const char* new_file_path = writer_path;
	void* pFileBuffer = NULL;
	void* AddSection_pfileBuffer = NULL;
	bool have_80_zero_Byte = true;
	PE_type PE;
	int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
	AddSection_pfileBuffer = calloc(1,filesize+AddSection_size);
	if (AddSection_pfileBuffer == NULL) {
		printf("分配空间失败");
		return ;
	}
	memcpy(AddSection_pfileBuffer,pFileBuffer, filesize);
	PE_tool(AddSection_pfileBuffer, &PE);
	for (int i = 0; i < 80; i+=8) {
	if (*(long long*)(PE.pSectionHeader+*(PE.NumberOfSection)*40+i)!=0) {	
		have_80_zero_Byte = false; 
		break;
	}
	}
	if (have_80_zero_Byte) {
		*PE.NumberOfSection += 1;
		Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
		Section_tool(AddSection_pfileBuffer, PE_Section, &PE);
		*PE.SizeOfImage += AddSection_size;
		char* New_section = PE.pSectionHeader + (*PE.NumberOfSection - 1) * 40;
		//新增节的名字
		*(long long*)(New_section) = 0x747474742e;
		*(int*)(New_section+0x08) = AddSection_size;
		if ((PE_Section[*PE.NumberOfSection - 2].Misc.VirtualSize) / (*PE.SectionAligment)) {
			*(int*)(New_section + 0x0c) =PE_Section[*PE.NumberOfSection - 2].VirtualAddress+ ((PE_Section[*PE.NumberOfSection - 2].Misc.VirtualSize) / (*PE.SectionAligment) + 1) * (*PE.SectionAligment);
		}else{
			*(int*)(New_section + 0x0c) = ((PE_Section[*PE.NumberOfSection - 2].Misc.VirtualSize) / (*PE.SectionAligment) + 1) * (*PE.SectionAligment) + PE_Section[*PE.NumberOfSection - 2].VirtualAddress;
		};
		*(int*)(New_section + 0x10) += AddSection_size;
		*(int*)(New_section + 0x14) = PE_Section[*PE.NumberOfSection - 2].PointerToRawData + PE_Section[*PE.NumberOfSection - 2].SizeOfRawData;
		*(int*)(New_section + 0x24) = 0x60500060;
		printf("******************NEW_PE**********************\n");
		PE_tool(AddSection_pfileBuffer, &PE);
		Section_tool(AddSection_pfileBuffer, PE_Section, &PE);
		MemeryTOFile(AddSection_pfileBuffer, filesize + AddSection_size, (char*)writer_path);
	}
	else {
		printf("空间不足，无法新增节");	
		Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
	    Section_tool(AddSection_pfileBuffer, PE_Section, &PE);
	}

	free(AddSection_pfileBuffer);
	free(pFileBuffer);
}
void MergeSection() {
	const char* file_path = read_path;
	const char* new_file_path = writer_path;
	void* pFileBuffer = NULL;
	void* ImageBuffer = NULL;
	void* newBuffer = NULL;
	PE_type PE;
	int filesize = ReadPEFile((char*)file_path, &pFileBuffer);
	PE_tool(pFileBuffer, &PE);
	Section_table* PE_Section = (Section_table*)malloc((*PE.NumberOfSection) * sizeof(Section_table));
	Section_tool(pFileBuffer, PE_Section, &PE);
	CopyFileBufferToImageBuffer(pFileBuffer, &ImageBuffer, &PE, PE_Section);
	CopyImageBufferToNewBuffer(ImageBuffer, &newBuffer, &PE, PE_Section, filesize);
	MemeryTOFile(newBuffer, filesize, (char*)new_file_path);
	free(newBuffer);
	free(pFileBuffer);
	free(ImageBuffer);
}