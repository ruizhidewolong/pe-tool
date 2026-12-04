#pragma once
#include "code.h"
extern char shellCode[];
//函数声明								
//**************************************************************************								
//ReadPEFile:将文件读取到缓冲区								
//参数说明：								
//lpszFile 文件路径								
//pFileBuffer 缓冲区指针								
//返回值说明：								
//读取失败返回0  否则返回实际读取的大小								
//**************************************************************************								
int ReadPEFile(char* lpszFile, void** pFileBuffer);
//**************************************************************************								
//CopyFileBufferToImageBuffer:将文件从FileBuffer复制到ImageBuffer								
//参数说明：								
//pFileBuffer  FileBuffer指针								
//pImageBuffer ImageBuffer指针								
//返回值说明：								
//读取失败返回0  否则返回复制的大小								
//**************************************************************************								
int CopyFileBufferToImageBuffer(void* pFileBuffer, void** pImageBuffer,PE_type* PE, Section_table* PE_Section);
//**************************************************************************								
//CopyImageBufferToImageNewBuffer:将ImageBuffer中的数据复制到新的缓冲区								
//参数说明：								
//pImageBuffer ImageBuffer指针								
// pImageNewBuffer ImageNewBuffer指针
// 	Imagesize 文件大小		
// extend 要扩大的大小					
//返回值说明：								
//读取失败返回0  否则返回复制的大小								
//**************************************************************************				
int CopyImageBufferToImageNewBuffer(void* pImageBuffer, void** pImageNewBuffer, int Imagesize,int extend);
//**************************************************************************								
//CopyImageBufferToNewBuffer:将ImageBuffer中的数据复制到新的缓冲区								
//参数说明：								
//pImageBuffer ImageBuffer指针								
//pNewBuffer NewBuffer指针								
//返回值说明：								
//读取失败返回0  否则返回复制的大小								
//**************************************************************************								
int CopyImageBufferToNewBuffer(void* pImageBuffer,void** pNewBuffer, PE_type* PE, Section_table* PE_Section,int filesize);
//**************************************************************************								
//MemeryTOFile:将内存中的数据复制到文件								
//参数说明：								
//pMemBuffer 内存中数据的指针								
//size 要复制的大小								
//lpszFile 要存储的文件路径								
//返回值说明：								
//读取失败返回0  否则返回复制的大小								
//**************************************************************************								
bool MemeryTOFile(void* pMemBuffer, size_t size, char* lpszFile);
//**************************************************************************								
//RvaToFileOffset:将内存偏移转换为文件偏移								
//参数说明：								
//pFileBuffer FileBuffer指针								
//dwRva RVA的值								
//返回值说明：								
//返回转换后的FOA的值  如果失败返回0								
//**************************************************************************								
int RvaToFileOffset(Section_table* PE_Section, int NumberOfSection, int dwRva);
