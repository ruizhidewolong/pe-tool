#pragma once
typedef struct {
	int* VirtualAddress;
	int size;
} Data_Directory_Item;
typedef struct {
	short* e_magic;
	int* e_Ifanew;
	short* Machine;
	short* NumberOfSection;
	short* SizeOfOptionalHeader;
	short* Magic;
	int* AddressOfEntryPoint;
	long long* ImageBase;
	int* SectionAligment;
	int* FileAligment;
	int* SizeOfImage;
	int* SizeOfHeaders;
	Data_Directory_Item DataDirectory[16];
	/// <summary>
	/// 下面的类型是在修改时使用
	/// </summary>
	char* pSectionHeader;
} PE_type;
typedef struct {
	long long Name;
	union 
	{
		int PhysicalAddress;
		int VirtualSize;
	} Misc;
	int VirtualAddress;
	int SizeOfRawData;
	int PointerToRawData;
	int Characteristics;
} Section_table;
typedef struct {
	int Characteristics;
	int TimeDateStamp;
	short MajorVersion;
	short MinorVersion;
	int Name;
	int Base;
	int NumberOfFunctions;
	int NumberOfNames;
	int AddressOfFunctions;
	int AddressOfNames;
	int AddressOfNameOrdinals;
} export_table_type;
//**************************************************************************								
//PETool:将文件从FileBuffer找到对应PE的结构								
//参数说明：								
//*File_Path  PE指针																
//**************************************************************************				
void PE_tool(void* File_Path,PE_type* PE);
void export_table_tool(void* pFileBuffer, export_table_type* export_table, Section_table* PE_Section, PE_type PE);
void Relocation_table(void* pFileBuffer, Section_table* PE_Section, PE_type PE);
void Section_tool(void* pFileBuffer, Section_table* PE_Section, PE_type* PE);
void move_export_table_tool(void* pFileBuffer, export_table_type* export_table, Section_table* PE_Section, PE_type PE);
void move_Relocation_table(void* pFileBuffer, Section_table* PE_Section, PE_type PE);
