import winreg
import json 

def get_installed_software():
    software_list = []
    
    registry_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ]

    for hkey in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
        for path in registry_paths:
            try:
                key = winreg.OpenKey(hkey, path)
                for i in range(0, winreg.QueryInfoKey(key)[0]):
                    subkey_name = winreg.EnumKey(key, i)
                    subkey_path = rf"{path}\{subkey_name}"
                    try:
                        subkey = winreg.OpenKey(hkey, subkey_path)
                        display_name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                        display_version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                        publisher = winreg.QueryValueEx(subkey, "Publisher")[0]
                        
                        software_list.append({
                            "name": display_name,
                            "version": display_version,
                            "publisher": publisher
                        })
                    except OSError:
                        pass
            except FileNotFoundError:
                pass

    return software_list

if __name__ == "__main__":
    print("Scanning local machine for installed software...")
    installed_apps = get_installed_software()
    
    if installed_apps:
        output_filename = 'software_inventory.json'
        print(f"\nFound {len(installed_apps)} installed applications.")
        print(f"Saving the list to '{output_filename}'...")
        
        with open(output_filename, 'w', encoding='utf-8') as f:
            json.dump(installed_apps, f, indent=4)
            
        print("Successfully saved software inventory.")
    else:
        print("Could not find any installed applications.")