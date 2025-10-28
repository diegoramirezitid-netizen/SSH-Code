import io
import textfsm
from netmiko import ConnectHandler
from netmiko.exceptions import NetMikoTimeoutException, NetMikoAuthenticationException

# Plantillas TextFSM para parsear comandos
TEMPLATE_ARP = r"""Value IP (\d+\.\d+\.\d+\.\d+)
Value MAC ([0-9a-fA-F.]+)
Value INTERFACE (\S+)

Start
  ^Internet\s+${IP}\s+\S+\s+${MAC}\s+ARPA\s+${INTERFACE} -> Record
"""

TEMPLATE_MAC = r"""Value VLAN (\d+)
Value MAC ([0-9a-fA-F.]+)
Value TYPE (\S+)
Value PORT (\S+)

Start
  ^\s*${VLAN}\s+${MAC}\s+${TYPE}\s+${PORT} -> Record
"""

def compilar_plantilla(plantilla):
    """Compila una plantilla TextFSM"""
    return textfsm.TextFSM(io.StringIO(plantilla))

def buscar_mac_por_ip(salida_arp, ip_buscada):
    """Busca la MAC address de una IP en la salida de ARP"""
    fsm = compilar_plantilla(TEMPLATE_ARP)
    try:
        for registro in fsm.ParseText(salida_arp):
            if registro[0] == ip_buscada:
                return registro[1]  # MAC address
    except:
        # Fallback: búsqueda manual en texto plano
        for linea in salida_arp.split('\n'):
            if ip_buscada in linea:
                partes = linea.split()
                if len(partes) >= 4:
                    return partes[3]
    return None

def buscar_puerto_por_mac(salida_mac, mac_buscada):
    """Busca el puerto de una MAC en la tabla MAC"""
    fsm = compilar_plantilla(TEMPLATE_MAC)
    try:
        for registro in fsm.ParseText(salida_mac):
            if registro[1].lower() == mac_buscada.lower():
                return registro[3]  # Puerto
    except:
        # Fallback: búsqueda manual en texto plano
        for linea in salida_mac.split('\n'):
            if mac_buscada.lower() in linea.lower():
                partes = linea.split()
                if len(partes) >= 4:
                    return partes[3]
    return None

def obtener_ip_vecino_cdp(salida_cdp):
    """Extrae la IP del vecino CDP de la salida del comando"""
    for linea in salida_cdp.split('\n'):
        if 'IP address:' in linea:
            return linea.split(':')[1].strip()
    return None

def rastrear_dispositivo(ip_switch, ip_buscada, ruta=None):
    """Rastrea un dispositivo saltando de switch en switch via CDP"""
    if ruta is None:
        ruta = []
    
    # Evitar loops infinitos
    if ip_switch in [switch['ip'] for switch in ruta]:
        print(f"⚠️  Loop detectado en {ip_switch}")
        return None
    
    print(f"\n🔍 Nivel {len(ruta)}: Analizando {ip_switch}")
    print(f"🎯 Buscando: {ip_buscada}")
    
    # Configuración del switch
    dispositivo = {
        "device_type": "cisco_ios",
        "host": ip_switch,
        "username": "cisco",
        "password": "cisco99",
        "secret": "cisco99"
    }
    
    try:
        # Conectar al switch
        print(f"🔌 Conectando a {ip_switch}...")
        conexion = ConnectHandler(**dispositivo)
        conexion.enable()
        print(f"✅ Conexión exitosa")
        
        # Obtener nombre del switch
        hostname = conexion.send_command("show run | include hostname")
        nombre_switch = hostname.replace("hostname", "").strip() if "hostname" in hostname else f"Switch-{ip_switch}"
        
        # Agregar a la ruta
        ruta.append({
            'nombre': nombre_switch,
            'ip': ip_switch,
            'nivel': len(ruta)
        })
        
        # 1. Buscar MAC en tabla ARP
        print("📋 Consultando tabla ARP...")
        salida_arp = conexion.send_command("show ip arp")
        mac_dispositivo = buscar_mac_por_ip(salida_arp, ip_buscada)
        
        if not mac_dispositivo:
            print("❌ IP no encontrada en tabla ARP")
            conexion.disconnect()
            return None
        
        print(f"✅ MAC encontrada: {mac_dispositivo}")
        
        # 2. Buscar puerto en tabla MAC
        print("🔎 Consultando tabla MAC...")
        salida_mac = conexion.send_command("show mac address-table")
        puerto = buscar_puerto_por_mac(salida_mac, mac_dispositivo)
        
        if not puerto:
            print("❌ MAC no encontrada en tabla MAC")
            conexion.disconnect()
            return None
        
        print(f"✅ Puerto encontrado: {puerto}")
        
        # 3. Verificar si hay vecino CDP en ese puerto
        print(f"📡 Consultando CDP para puerto {puerto}...")
        salida_cdp = conexion.send_command(f"show cdp neighbors {puerto} detail")
        
        # Buscar IP del vecino CDP
        ip_vecino = obtener_ip_vecino_cdp(salida_cdp)
        
        if ip_vecino:
            print(f"🔗 Vecino CDP encontrado: {ip_vecino}")
            print(f"🔄 Saltando al siguiente switch...")
            conexion.disconnect()
            
            # Llamada recursiva al siguiente switch
            resultado = rastrear_dispositivo(ip_vecino, ip_buscada, ruta)
            
            if resultado:
                return resultado
            else:
                return {
                    'encontrado': True,
                    'ip_dispositivo': ip_buscada,
                    'mac_dispositivo': mac_dispositivo,
                    'puerto': puerto,
                    'switch_actual': nombre_switch,
                    'ip_switch_actual': ip_switch,
                    'ruta': ruta,
                    'tipo': 'INTERMEDIO',
                    'nota': f'No se pudo continuar desde {ip_vecino}'
                }
        
        # 4. Si no hay vecino CDP, es el host final
        print(f"🎯 ¡HOST FINAL ENCONTRADO!")
        print(f"📍 Conectado directamente a: {nombre_switch}")
        print(f"🔌 Puerto físico: {puerto}")
        
        conexion.disconnect()
        
        return {
            'encontrado': True,
            'ip_dispositivo': ip_buscada,
            'mac_dispositivo': mac_dispositivo,
            'puerto': puerto,
            'switch_final': nombre_switch,
            'ip_switch_final': ip_switch,
            'ruta': ruta,
            'tipo': 'HOST_FINAL'
        }
        
    except NetMikoTimeoutException:
        print(f"❌ Timeout al conectar a {ip_switch}")
        return None
    except NetMikoAuthenticationException:
        print(f"❌ Error de autenticación en {ip_switch}")
        return None
    except Exception as e:
        print(f"❌ Error inesperado: {str(e)}")
        return None

def main():
    """Función principal"""
    print("🕵️ RASTREADOR INTELIGENTE DE DISPOSITIVOS")
    print("=" * 50)
    print("Basado en CDP + ARP + MAC Tables")
    print("=" * 50)
    
    # Pedir datos al usuario
    ip_switch_inicial = input("Ingresa la IP del switch inicial: ").strip()
    ip_buscada = input("Ingresa la IP del dispositivo a buscar: ").strip()
    
    print(f"\n🚀 Iniciando rastreo automático...")
    print(f"🔌 Switch inicial: {ip_switch_inicial}")
    print(f"🎯 Dispositivo objetivo: {ip_buscada}")
    print("=" * 50)
    
    # Iniciar el rastreo
    resultado = rastrear_dispositivo(ip_switch_inicial, ip_buscada)
    
    # Mostrar resultados
    print(f"\n{'='*80}")
    print("INFORME FINAL DE LOCALIZACIÓN")
    print(f"{'='*80}")
    
    if resultado and resultado['encontrado']:
        if resultado['tipo'] == 'HOST_FINAL':
            print("✅ ¡HOST FINAL LOCALIZADO EXITOSAMENTE!")
            print(f"\n📊 INFORMACIÓN EXACTA:")
            print(f"  🔹 IP del dispositivo: {resultado['ip_dispositivo']}")
            print(f"  🔹 MAC Address: {resultado['mac_dispositivo']}")
            print(f"  🔹 Switch final: {resultado['switch_final']}")
            print(f"  🔹 IP del switch: {resultado['ip_switch_final']}")
            print(f"  🔹 Puerto físico: {resultado['puerto']}")
            
            print(f"\n🗺️  RUTA COMPLETA:")
            for i, switch in enumerate(resultado['ruta']):
                print(f"   {i+1}. {switch['nombre']} ({switch['ip']})")
            
            print(f"\n💡 El dispositivo está conectado DIRECTAMENTE a:")
            print(f"   {resultado['switch_final']} en el puerto {resultado['puerto']}")
            
        else:
            print("⚠️  RASTREO INCOMPLETO")
            print(f"\n📊 INFORMACIÓN PARCIAL:")
            print(f"  🔹 IP del dispositivo: {resultado['ip_dispositivo']}")
            print(f"  🔹 MAC Address: {resultado['mac_dispositivo']}")
            print(f"  🔹 Último switch: {resultado['switch_actual']}")
            print(f"  🔹 Puerto: {resultado['puerto']}")
            print(f"  🔹 Nota: {resultado['nota']}")
            
    else:
        print("❌ DISPOSITIVO NO ENCONTRADO")
        print(f"\n🔧 Posibles causas:")
        print(f"   • El dispositivo {ip_buscada} está apagado")
        print(f"   • No está en la red accesible desde este switch")
        print(f"   • Problemas de conectividad")

if __name__ == "__main__":
    main()