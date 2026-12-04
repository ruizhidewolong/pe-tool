#define _CRT_SECURE_NO_WARNINGS
#include "code.h"
#include "Globle.h"
#include <cstdio>
#include <corecrt_malloc.h>
#include<string.h>

void PE_tool(void* pfilebuffer,PE_type* PE) {
	char* pDosHeader = NULL;
	char* pNTHeader = NULL;
	char* pPEHeader = NULL;
	char* pOptionHeader = NULL;
	char* pIamge_Data_Directory = NULL;
	char* pSectionHeader = NULL;
	int option_size = 0;
	printf("***********************DOS*************************\n");
	PE->e_magic = (short*)pfilebuffer;
	printf("e_magic:%04x\n", *PE->e_magic);
	PE->e_Ifanew = (int*)((char*)pfilebuffer + 0x3c);
	printf("e_Ifanew:%08x\n", *PE->e_Ifanew);
	printf("***********************NT*************************\n");
	pNTHeader = (char*)((char*)pfilebuffer+*(int*)((char*)pfilebuffer + 0x3c));
	printf("Signature:%08x\n", *(int*)pNTHeader);
	printf("***********************PE*************************\n");
	PE->Machine = (short*)(pNTHeader + 0x4);
	printf("Machine:%01x\n", *PE->Machine);
	PE->NumberOfSection = (short*)(pNTHeader + 0x6);
	printf("NumberOfSection:%04x\n", *PE->NumberOfSection);
	PE->SizeOfOptionalHeader = (short*)(pNTHeader + 0x14);
	printf("SizeOfOptionHeader:%04x\n", *PE->SizeOfOptionalHeader);
	printf("***********************Option_PE*************************\n");
	pOptionHeader = (pNTHeader+0x18);
	PE->Magic = (short*)(pOptionHeader);
	printf("Magic:%04x\n", *PE->Magic);
	PE->AddressOfEntryPoint = (int*)(pOptionHeader + 0x10);
	printf("AddressOfEntryPoint:%08x\n", *PE->AddressOfEntryPoint);
	if (*PE->Magic == 0x10b) {
		option_size = 0x60;
		PE->ImageBase = (long long*)(pOptionHeader + 0x1c);
	}
	else {
		option_size = 0x70;
		PE->ImageBase = (long long*)(pOptionHeader + 0x18);	
	}
	printf("ImageBase:%llx\n", *PE->ImageBase);
	PE->SectionAligment = (int*)(pOptionHeader + 0x20);
	printf("SectionAligment:%08x\n", *PE->SectionAligment);
	PE->FileAligment = (int*)(pOptionHeader + 0x24);
	printf("FileAligment:%08x\n", *PE->FileAligment);
	PE->SizeOfImage = (int*)(pOptionHeader + 0x38);
	printf("SizeOfImage:%08x\n", *PE->SizeOfImage);
	PE->SizeOfHeaders = (int*)(pOptionHeader + 0x3c);
	printf("SizeOfHeaders:%08x\n", *PE->SizeOfHeaders);
	printf("DllCharacteristics:%04x\n", *(short*)(pOptionHeader + 0x3c));
	//重点在32位下偏移加0x60,在64位下偏移加0x70**************************
	pIamge_Data_Directory = pOptionHeader +option_size;
	for (int i = 0; i < 16; i++) {
		PE->DataDirectory[i].VirtualAddress = (int*)pIamge_Data_Directory;
		printf("第%d个表：VirtualAddress:%08x\n", i + 1, *PE->DataDirectory[i].VirtualAddress);
		pIamge_Data_Directory += 0x08;
	};
	PE->pSectionHeader = (pOptionHeader + *PE->SizeOfOptionalHeader);
}
void export_table_tool(void* pFileBuffer, export_table_type* export_table, Section_table* PE_Section,PE_type PE) {
	int FOA = RvaToFileOffset(PE_Section, *PE.NumberOfSection, *PE.DataDirectory[0].VirtualAddress);
	if (FOA == 0){
		printf("导出表为空\n");
	}
	else {	
		export_table->Name = *(int*)((char*)pFileBuffer + FOA+0x0c);
		export_table->Base = *(int*)((char*)pFileBuffer + FOA + 0x10);
		export_table->NumberOfFunctions = *(int*)((char*)pFileBuffer + FOA + 0x14);
		export_table->NumberOfNames = *(int*)((char*)pFileBuffer + FOA + 0x18);
		export_table->AddressOfFunctions = *(int*)((char*)pFileBuffer + FOA + 0x1c);
		export_table->AddressOfNames = *(int*)((char*)pFileBuffer + FOA + 0x20);
		export_table->AddressOfNameOrdinals = *(int*)((char*)pFileBuffer + FOA + 0x24);
		printf("*********************导出表*******************\nName:%04x\nBase:%04x\nNumberOfFunctions:%04x\nNumberOfNames:%04x\nAddressOfFuntions:%04x\nAddressOfNames:%04x\nAddressOfNameOrdinals:%04x\n",export_table->Name, export_table->Base,export_table->NumberOfFunctions,export_table->NumberOfNames,export_table->AddressOfFunctions,export_table->AddressOfNames,export_table->AddressOfNameOrdinals);
		printf("*********************函数地址表****************************\n");
		int Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfFunctions);
		for (int i = 0; i < export_table->NumberOfFunctions;i++) {
			printf("函数地址%04x\n", *(int*)((char*)pFileBuffer + Funtion_Fov));
			Funtion_Fov += 4;
		}
		printf("*********************函数名称表****************************\n");
		Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfNames);
		for (int i = 0; i < export_table->NumberOfNames; i++) {
			printf("函数--：%04x\n", *(int*)((char*)pFileBuffer + Funtion_Fov));
			int name =RvaToFileOffset(PE_Section, *PE.NumberOfSection, *(int*)((char*)pFileBuffer + Funtion_Fov));
			printf("函数名称：%s\n", (char*)((char*)pFileBuffer+name));
			Funtion_Fov += 4;
		}
		printf("*********************函数序号表****************************\n");
		Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfNameOrdinals);
		for (int i = 0; i < export_table->NumberOfNames; i++) {
			printf("函数序号：%02x\n", *(short*)((char*)pFileBuffer + Funtion_Fov));
			Funtion_Fov += 2;
		}
	}
}
void Relocation_table(void* pFileBuffer,  Section_table* PE_Section, PE_type PE) {
	int FOV = RvaToFileOffset(PE_Section, *PE.NumberOfSection, *PE.DataDirectory[5].VirtualAddress);
	for (;;) {
		printf("***********************************************************\n");
		printf("%04x\n",*(int*)((char*)pFileBuffer+FOV));
		int SizeofBlock = *(int*)((char*)pFileBuffer + FOV + 0x4);
		printf("%04x\n",SizeofBlock);	
		for (int i = 0; i < (SizeofBlock - 8)/2;i++) {
			int lacation_FOV = 0;
			printf("第%d项：地址%x%x  属性:%x\n",i+1, *(unsigned char*)((char*)pFileBuffer + FOV + 0x8+ lacation_FOV), *(unsigned char*)((char*)pFileBuffer + FOV + 0x9 + lacation_FOV)&0xf, (*(unsigned char*)((char*)pFileBuffer + FOV + 0x9 + lacation_FOV)&0xf0)/0xf);
			lacation_FOV += 2;
		}
		printf("***********************************************************\n");
		FOV = FOV + SizeofBlock;
		if (*(int*)((char*)pFileBuffer + FOV) == 0) { break; }
		
	}
}
void move_Relocation_table(void* pFileBuffer, Section_table* PE_Section, PE_type PE) {
	int FOV = RvaToFileOffset(PE_Section, *PE.NumberOfSection, *PE.DataDirectory[5].VirtualAddress);
	for (;;) {
		printf("***********************************************************\n");
		printf("%04x\n", *(int*)((char*)pFileBuffer + FOV));
		int SizeofBlock = *(int*)((char*)pFileBuffer + FOV + 0x4);
		printf("%04x\n", SizeofBlock);
		for (int i = 0; i < (SizeofBlock - 8) / 2; i++) {
			int lacation_FOV = 0;
			printf("第%d项：地址%x%x  属性:%x\n", i + 1, *(unsigned char*)((char*)pFileBuffer + FOV + 0x8 + lacation_FOV), *(unsigned char*)((char*)pFileBuffer + FOV + 0x9 + lacation_FOV) & 0xf, (*(unsigned char*)((char*)pFileBuffer + FOV + 0x9 + lacation_FOV) & 0xf0) / 0xf);
			lacation_FOV += 2;
		}
		printf("***********************************************************\n");
		FOV = FOV + SizeofBlock;
		if (*(int*)((char*)pFileBuffer + FOV) == 0) { break; }

	}
}
void move_export_table_tool(void* pFileBuffer, export_table_type* export_table, Section_table* PE_Section, PE_type PE) {
	int FOA = RvaToFileOffset(PE_Section, *PE.NumberOfSection, *PE.DataDirectory[0].VirtualAddress);
	int move_FOA = RvaToFileOffset(PE_Section, *PE.NumberOfSection, PE_Section[*PE.NumberOfSection - 1].VirtualAddress);
	if (FOA == 0) {
		printf("导出表为空\n");
		return;
	}
	else {
		memcpy((int*)((char*)pFileBuffer +move_FOA),(int*)((char*)pFileBuffer + FOA),0x28);
		export_table->Name = *(int*)((char*)pFileBuffer + FOA + 0x0c);
		export_table->Base = *(int*)((char*)pFileBuffer + FOA + 0x10);
		export_table->NumberOfFunctions = *(int*)((char*)pFileBuffer + FOA + 0x14);
		export_table->NumberOfNames = *(int*)((char*)pFileBuffer + FOA + 0x18);
		export_table->AddressOfFunctions = *(int*)((char*)pFileBuffer + FOA + 0x1c);
		export_table->AddressOfNames = *(int*)((char*)pFileBuffer + FOA + 0x20);
		export_table->AddressOfNameOrdinals = *(int*)((char*)pFileBuffer + FOA + 0x24);
		//*********************函数地址表****************************
		int Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfFunctions);
		memcpy((int*)((char*)pFileBuffer + move_FOA+0x28), (int*)((char*)pFileBuffer + Funtion_Fov), export_table->NumberOfFunctions*4);
		//*********************函数序号表****************************
		Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfNameOrdinals);
		memcpy((int*)((char*)pFileBuffer + move_FOA + 0x28+ export_table->NumberOfFunctions * 4), (int*)((char*)pFileBuffer + Funtion_Fov), export_table->NumberOfNames*2);
		//*********************函数名称表****************************
		Funtion_Fov = RvaToFileOffset(PE_Section, *PE.NumberOfSection, export_table->AddressOfNames);
		memcpy((int*)((char*)pFileBuffer + move_FOA + 0x28 + export_table->NumberOfFunctions * 4+ export_table->NumberOfNames * 2), (int*)((char*)pFileBuffer + Funtion_Fov), export_table->NumberOfNames * 4);
		for (int i = 0,sl_end=0; i < export_table->NumberOfNames; i++) {
			int name = RvaToFileOffset(PE_Section, *PE.NumberOfSection, *(int*)((char*)pFileBuffer + Funtion_Fov));
			int sl=strlen((char*)((char*)pFileBuffer + name));
			memcpy((int*)((char*)pFileBuffer + move_FOA + 0x28 + export_table->NumberOfFunctions * 4 + export_table->NumberOfNames * 2+ export_table->NumberOfNames * 4+sl_end), (int*)((char*)pFileBuffer + name), sl);
			*(int*)((char*)pFileBuffer + move_FOA + 0x28 + export_table->NumberOfFunctions * 4 + export_table->NumberOfNames * 2+i*4)= PE_Section[*PE.NumberOfSection - 1].VirtualAddress + 0x28 + export_table->NumberOfFunctions * 4 + export_table->NumberOfNames * 2 + export_table->NumberOfNames * 4 + sl_end;
			sl_end = sl+1+sl_end;
			Funtion_Fov += 4;
		}
		//修改AddressOfFunctions  AddressOfNames  AddressOfNameOrdinals
		*(int*)((char*)pFileBuffer + move_FOA + 0x1c) = PE_Section[*PE.NumberOfSection - 1].VirtualAddress + 0x28;
		*(int*)((char*)pFileBuffer + move_FOA + 0x20) = PE_Section[*PE.NumberOfSection - 1].VirtualAddress + 0x28 + export_table->NumberOfFunctions * 4 + export_table->NumberOfNames * 2;
		*(int*)((char*)pFileBuffer + move_FOA + 0x24) = PE_Section[*PE.NumberOfSection - 1].VirtualAddress + 0x28 + export_table->NumberOfFunctions * 4;
		*PE.DataDirectory[0].VirtualAddress = PE_Section[*PE.NumberOfSection - 1].VirtualAddress;
	}
}
void Section_tool(void* pFileBuffer, Section_table* PE_Section, PE_type* PE) {
	printf("***********************Section*************************\n");
	char* interim = PE->pSectionHeader;
	for (int i = 0; i < *PE->NumberOfSection; i++) {
		PE_Section[i].Name = *(long long*)(PE->pSectionHeader);
		PE_Section[i].Misc.VirtualSize = *(int*)(PE->pSectionHeader + 0x08);
		PE_Section[i].VirtualAddress = *(int*)(PE->pSectionHeader + 0x0c);
		PE_Section[i].SizeOfRawData = *(int*)(PE->pSectionHeader + 0x10);
		PE_Section[i].PointerToRawData = *(int*)(PE->pSectionHeader + 0x14);
		PE_Section[i].Characteristics = *(int*)(PE->pSectionHeader + 0x24);
		printf("***********************第%d个节表的属性*************************\n",i+1);
		printf("name:%8s\n", (char*)&PE_Section[i].Name);
		printf("Misc.VirtualSize:%08x\n", PE_Section[i].Misc.VirtualSize);
		printf("VirtualAddress:%08x\n", PE_Section[i].VirtualAddress);
		printf("SizeOfRawData:%08x\n", PE_Section[i].SizeOfRawData);
		printf("PointerToRawData:%08x\n", PE_Section[i].PointerToRawData);
		printf("Characteristics:%08x\n", PE_Section[i].Characteristics);
		PE->pSectionHeader = PE->pSectionHeader + 0x28;
	}	
	PE->pSectionHeader = interim;
};